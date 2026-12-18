//! Keeper Next broker RPC handlers, bounded JIT approval queue (`request_id` deduplication),
//! `kp://` URI resolution over unlocked vaults, and security alert recording.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{ErrorCode, MAX_SSH_TIMEOUT, UPLOAD_LIMIT};
use keeper_core::scrub::scrub_multiline_output;
use keeper_core::totp::entry_totp;
use keeper_core::uri::{
    validate_policy_origin, EntryPolicyHints, PreferredTier, SecretField, SecretUri,
    POLICY_ATTR_ENV_MAP,
};
use keeper_core::usage::{EditOperation, PasswordSource};
use keeper_policy::{
    now_unix_secs, Attribution, BeginActivity, EditPolicy, FinishActivity, RuleDecision,
    RuleEvalQuery, RuleTier, SavedRule, StartupUnlockStatus, SECURITY_ALERT_EXFIL_BLOCKED,
    SECURITY_ALERT_REDACTION_TRIGGERED,
};
use keeper_transports::contract::{
    SecretMaterial, SshDownloadRequest, SshExecRequest, SshResultResponse, SshUploadRequest,
};
use keeper_transports::http_next::{
    execute_next_http_request, NextHttpAuth, NextHttpRequest, NEXT_HTTP_DEFAULT_TIMEOUT_SECS,
    NEXT_HTTP_MAX_RESPONSE_BYTES,
};
use keeper_transports::proxy::{
    run_proxy_command, ApprovedOrigin, ProxyRunSpec, ProxySecretMapping, DEFAULT_PROXY_TIMEOUT_SECS,
};
use keeper_transports::runner::{
    check_exfil_guardrail, run_tier2_command, validate_env_var_name, RunCommandSpec,
    SecretEnvBinding, SecretFileBinding, SecretStdinBinding, DEFAULT_RUN_TIMEOUT_SECS,
};
use keeper_transports::ssh::{contains_forbidden_bytes, normalize_ssh_fingerprint_hex};
use keeper_vault::{SecretPayload, SecretPurpose};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::sync::Notify;
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::consumers::{
    validate_pairable_autonomous_exe_path, AutonomousPairError, ConsumerScope, ConsumerStoreError,
};
use crate::error::{BrokerError, BrokerResult};
use crate::scoped::{
    edit_request_to_vault_spec, BrokerRequestContext, CallerIdentity, ScopedBroker,
};
use crate::secret_ref::{DEFAULT_SECRET_REF_TTL_SECS, MAX_SECRET_REF_TTL_SECS};
use crate::ssh::{
    DEFAULT_SSH_DOWNLOAD_BASE64_BYTES, DEFAULT_SSH_DOWNLOAD_TEXT_BYTES, MAX_SSH_DOWNLOAD_BYTES,
};
use crate::util::{
    decode_base64, encode_base64, opt_bool_field, opt_i64_field, opt_string_field, opt_u64_field,
    opt_uuid_field, proto_err, reject_unknown_keys, req_nonempty_str, req_uuid_field, sha256_hex,
};

/// Wire operation names for Keeper Next RPCs (strictly excluding `redeem_secret_ref` and
/// `consumer_redeem_secret_ref`!).
pub const NEXT_OPERATIONS: &[&str] = &[
    "next_search",
    "next_resolve_check",
    "next_http_request",
    "next_proxy_run",
    "next_run_command",
    "next_mint_secret_ref",
    "next_approval_status",
    "next_rules_list",
    "next_rules_revoke",
    "next_ssh_exec",
    "next_ssh_upload",
    "next_ssh_download",
    "next_vault_edit",
    "next_doctor_status",
    "next_pair_consumer",
];

/// Lifetime of a pending JIT Decision Card in [`NextApprovalQueue`] (5 minutes).
pub const NEXT_APPROVAL_TTL_SECS: u64 = 300;
/// Default bounded JIT wait timeout per agent RPC call (45 seconds).
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 45;
/// Maximum allowed bounded JIT wait timeout per agent RPC call (120 seconds).
pub const MAX_WAIT_TIMEOUT_SECS: u64 = 120;

/// Status of a bounded JIT approval ticket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

impl NextApprovalStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }
}

/// Owner decision applied to a pending Next JIT approval ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextApprovalDecision {
    /// Approve this single request once (no persistent rule or session grant).
    AllowOnce,
    /// Approve and create an ephemeral broker-bound session grant.
    AllowSession {
        session_token: String,
        ttl_secs: i64,
    },
    /// Approve and persist an `"Always allow"` [`SavedRule`] (subject to Tier 2 interpreter guardrail).
    AlwaysAllow,
    /// Decline the request.
    Deny,
}

/// Public DTO describing a pending Next JIT approval for the owner UI / tests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextPendingApproval {
    pub request_id: Uuid,
    pub tier: RuleTier,
    pub summary: String,
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub entry_title: String,
    pub origins: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub executable_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consumer_id: Option<String>,
    pub status: NextApprovalStatus,
    pub expires_at_unix: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NextApprovalTarget {
    pub vault_id: Uuid,
    pub entry_id: Uuid,
    pub entry_title: String,
    pub origins: Vec<String>,
    pub executable_name: Option<String>,
    pub consumer_id: Option<String>,
}

struct NextApprovalEntry {
    info: NextPendingApproval,
    targets: Vec<NextApprovalTarget>,
    fingerprint: String,
    expires_at: Instant,
    consumed: bool,
    notify: Arc<Notify>,
}

/// Deduplicated bounded JIT approval queue keeping Decision Cards alive for 5 minutes.
#[derive(Default)]
pub struct NextApprovalQueue {
    entries: Mutex<HashMap<Uuid, NextApprovalEntry>>,
}

pub(crate) enum NextWaitOutcome {
    Approved,
    AlreadyConsumed,
    ScopeMismatch,
    Denied,
    Expired,
    Pending {
        request_id: Uuid,
        tier: RuleTier,
        summary: String,
        expires_in_secs: u64,
    },
}

impl NextApprovalQueue {
    /// Creates a new empty [`NextApprovalQueue`].
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_locked(map: &mut HashMap<Uuid, NextApprovalEntry>, now: Instant) {
        for entry in map.values_mut() {
            if entry.info.status == NextApprovalStatus::Pending && entry.expires_at <= now {
                entry.info.status = NextApprovalStatus::Expired;
                entry.notify.notify_waiters();
            }
        }
        // Keep recently decided/expired entries for 10 minutes so `approval_status` queries see them.
        let hard_cutoff = Duration::from_secs(600);
        map.retain(|_, e| now.saturating_duration_since(e.expires_at) < hard_cutoff);
    }

    /// Lists currently pending, unexpired JIT approvals.
    pub fn pending(&self) -> Vec<NextPendingApproval> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard
            .values()
            .filter(|e| e.info.status == NextApprovalStatus::Pending && e.expires_at > now)
            .map(|e| e.info.clone())
            .collect()
    }

    /// Looks up status metadata for `request_id`.
    pub fn status(&self, request_id: Uuid) -> Option<(NextPendingApproval, u64)> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard.get(&request_id).map(|e| {
            let rem = e
                .expires_at
                .checked_duration_since(now)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            (e.info.clone(), rem)
        })
    }

    pub(crate) fn status_with_targets(
        &self,
        request_id: Uuid,
    ) -> Option<(NextPendingApproval, Vec<NextApprovalTarget>)> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard
            .get(&request_id)
            .map(|e| (e.info.clone(), e.targets.clone()))
    }

    /// Submits a new pending approval (or attaches to an existing matching `request_id` or
    /// identical pending `fingerprint` without creating a duplicate Decision Card) and waits
    /// up to `wait_timeout`.
    ///
    /// Security invariants:
    /// - Existing `request_id` MUST match `fingerprint` (`ScopeMismatch` otherwise).
    /// - Unknown client-supplied `request_id` values are NEVER inserted; the broker always mints
    ///   a fresh `Uuid::new_v4()`.
    /// - `notified_owned()` is pinned and `.enable()`d BEFORE releasing the mutex lock so
    ///   concurrent owner `decide()` calls can never trigger a lost-wakeup race.
    /// - `Approved` tickets are consumed atomically (`!entry.consumed`) so at most ONE waiter
    ///   succeeds on an `AllowOnce` approval.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn submit_or_wait(
        &self,
        requested_id: Option<Uuid>,
        fingerprint: String,
        tier: RuleTier,
        targets: Vec<NextApprovalTarget>,
        summary: String,
        wait_timeout: Duration,
    ) -> NextWaitOutcome {
        let primary = targets.first().cloned().unwrap_or(NextApprovalTarget {
            vault_id: Uuid::nil(),
            entry_id: Uuid::nil(),
            entry_title: String::new(),
            origins: Vec::new(),
            executable_name: None,
            consumer_id: None,
        });
        let mut all_origins = Vec::new();
        for t in &targets {
            for o in &t.origins {
                if !all_origins.contains(o) {
                    all_origins.push(o.clone());
                }
            }
        }

        let (request_id, notified) = {
            let now = Instant::now();
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut guard = self.entries.lock();
            Self::prune_locked(&mut guard, now);

            // 1. Check explicit `request_id` first — strictly enforcing scope fingerprint match!
            if let Some(req_id) = requested_id {
                if let Some(existing) = guard.get_mut(&req_id) {
                    if existing.fingerprint != fingerprint {
                        return NextWaitOutcome::ScopeMismatch;
                    }
                    match existing.info.status {
                        NextApprovalStatus::Approved if !existing.consumed => {
                            existing.consumed = true;
                            return NextWaitOutcome::Approved;
                        }
                        NextApprovalStatus::Approved => return NextWaitOutcome::AlreadyConsumed,
                        NextApprovalStatus::Denied => return NextWaitOutcome::Denied,
                        NextApprovalStatus::Expired => return NextWaitOutcome::Expired,
                        NextApprovalStatus::Pending => {
                            let mut notified =
                                Box::pin(Arc::clone(&existing.notify).notified_owned());
                            notified.as_mut().enable();
                            (req_id, notified)
                        }
                    }
                } else if let Some((existing_id, existing_notify)) = guard
                    .values()
                    .find(|e| {
                        e.info.status == NextApprovalStatus::Pending
                            && e.fingerprint == fingerprint
                            && e.expires_at > now
                    })
                    .map(|e| (e.info.request_id, Arc::clone(&e.notify)))
                {
                    let mut notified = Box::pin(existing_notify.notified_owned());
                    notified.as_mut().enable();
                    (existing_id, notified)
                } else {
                    // NEVER insert an unknown client-supplied UUID; always mint broker-generated UUID!
                    let new_id = Uuid::new_v4();
                    let n = Arc::new(Notify::new());
                    let mut notified = Box::pin(Arc::clone(&n).notified_owned());
                    notified.as_mut().enable();
                    guard.insert(
                        new_id,
                        NextApprovalEntry {
                            info: NextPendingApproval {
                                request_id: new_id,
                                tier,
                                summary: summary.clone(),
                                vault_id: primary.vault_id,
                                entry_id: primary.entry_id,
                                entry_title: primary.entry_title,
                                origins: all_origins,
                                executable_name: primary.executable_name,
                                consumer_id: primary.consumer_id,
                                status: NextApprovalStatus::Pending,
                                expires_at_unix: now_unix + NEXT_APPROVAL_TTL_SECS as i64,
                            },
                            targets,
                            fingerprint,
                            expires_at: now + Duration::from_secs(NEXT_APPROVAL_TTL_SECS),
                            consumed: false,
                            notify: n,
                        },
                    );
                    (new_id, notified)
                }
            } else if let Some((existing_id, existing_notify)) = guard
                .values()
                .find(|e| {
                    e.info.status == NextApprovalStatus::Pending
                        && e.fingerprint == fingerprint
                        && e.expires_at > now
                })
                .map(|e| (e.info.request_id, Arc::clone(&e.notify)))
            {
                // Deduplicate identical concurrent/retried pending approvals!
                let mut notified = Box::pin(existing_notify.notified_owned());
                notified.as_mut().enable();
                (existing_id, notified)
            } else {
                let new_id = Uuid::new_v4();
                let n = Arc::new(Notify::new());
                let mut notified = Box::pin(Arc::clone(&n).notified_owned());
                notified.as_mut().enable();
                guard.insert(
                    new_id,
                    NextApprovalEntry {
                        info: NextPendingApproval {
                            request_id: new_id,
                            tier,
                            summary: summary.clone(),
                            vault_id: primary.vault_id,
                            entry_id: primary.entry_id,
                            entry_title: primary.entry_title,
                            origins: all_origins,
                            executable_name: primary.executable_name,
                            consumer_id: primary.consumer_id,
                            status: NextApprovalStatus::Pending,
                            expires_at_unix: now_unix + NEXT_APPROVAL_TTL_SECS as i64,
                        },
                        targets,
                        fingerprint,
                        expires_at: now + Duration::from_secs(NEXT_APPROVAL_TTL_SECS),
                        consumed: false,
                        notify: n,
                    },
                );
                (new_id, notified)
            }
        };

        // Wait bounded up to `wait_timeout` (notified was already enabled while holding the lock).
        if !wait_timeout.is_zero() {
            let _ = timeout(wait_timeout, notified).await;
        }

        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        let Some(entry) = guard.get_mut(&request_id) else {
            return NextWaitOutcome::Expired;
        };
        match entry.info.status {
            NextApprovalStatus::Approved if !entry.consumed => {
                entry.consumed = true;
                NextWaitOutcome::Approved
            }
            NextApprovalStatus::Approved => NextWaitOutcome::AlreadyConsumed,
            NextApprovalStatus::Denied => NextWaitOutcome::Denied,
            NextApprovalStatus::Expired => NextWaitOutcome::Expired,
            NextApprovalStatus::Pending => {
                let expires_in_secs = entry
                    .expires_at
                    .checked_duration_since(now)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                NextWaitOutcome::Pending {
                    request_id,
                    tier: entry.info.tier,
                    summary: entry.info.summary.clone(),
                    expires_in_secs,
                }
            }
        }
    }

    /// Resolves a pending JIT approval ticket on behalf of the vault owner.
    pub(crate) fn decide(&self, request_id: Uuid, approved: bool) -> Option<NextPendingApproval> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        let entry = guard.get_mut(&request_id)?;
        if entry.info.status != NextApprovalStatus::Pending {
            return None;
        }
        entry.info.status = if approved {
            NextApprovalStatus::Approved
        } else {
            NextApprovalStatus::Denied
        };
        let cloned = entry.info.clone();
        entry.notify.notify_waiters();
        Some(cloned)
    }
}

#[derive(Debug, Clone)]
struct AuthTargetSpec {
    vault_id: Uuid,
    entry_id: Uuid,
    entry_title: String,
    origins: Vec<String>,
    executable_name: Option<String>,
    raw_executable: Option<String>,
    preferred_tier: Option<PreferredTier>,
    consumer_id: Option<String>,
    scope_qualifier: Option<String>,
}

/// Outcome of [`ScopedBroker::authorize_next_actions`].
pub(crate) enum NextAuthOutcome {
    Authorized { autonomous: bool },
    Pending(Value),
}

/// Resolved non-secret entry metadata from [`ScopedBroker`]'s unlocked workspace snapshots.
#[derive(Debug, Clone)]
pub(crate) struct ResolvedBrokerEntry {
    pub vault_id: Uuid,
    pub vault_name: String,
    pub entry_id: Uuid,
    pub title: String,
    pub group_path: Vec<String>,
    pub uri: String,
    pub id_uri: String,
    pub field: SecretField,
    pub username: String,
    pub url: String,
    pub has_totp: bool,
    pub custom_attribute_keys: Vec<String>,
    pub attachments: Vec<String>,
    pub policy_hints: EntryPolicyHints,
}

#[derive(Debug, Clone)]
enum ResolveUriError {
    VaultLocked {
        vault_name: String,
    },
    AmbiguousUri {
        uri: String,
        candidates: Vec<String>,
    },
    NotFound(String),
    InvalidUri(String),
}

impl ResolveUriError {
    fn into_protocol(self) -> BrokerError {
        match self {
            Self::VaultLocked { vault_name } => proto_err(
                ErrorCode::Unavailable,
                format!("Vault '{vault_name}' is locked. Unlock it in Keeper and retry."),
            )
            .into(),
            Self::AmbiguousUri { uri, candidates } => proto_err(
                ErrorCode::InvalidRequest,
                format!(
                    "Ambiguous URI '{uri}'. Use one of the deterministic UUID URIs: {}",
                    candidates.join(", ")
                ),
            )
            .into(),
            Self::NotFound(msg) => proto_err(ErrorCode::InvalidRequest, msg).into(),
            Self::InvalidUri(msg) => proto_err(ErrorCode::InvalidRequest, msg).into(),
        }
    }
}

impl ScopedBroker {
    /// Lists currently pending Next JIT approval requests (for owner UI / tests).
    pub fn pending_next_approvals(&self) -> Vec<NextPendingApproval> {
        self.next_approvals().pending()
    }

    /// Owner-side helper deciding a pending Next JIT approval request.
    ///
    /// - `AllowOnce`: approves the single request.
    /// - `AllowSession`: creates an ephemeral broker-bound [`keeper_policy::SessionGrant`] and approves.
    /// - `AlwaysAllow`: persists a [`SavedRule`] (strictly enforcing Tier 2 interpreter guardrail!) and approves.
    /// - `Deny`: declines the request.
    pub fn decide_next_approval(
        &self,
        request_id: Uuid,
        decision: NextApprovalDecision,
    ) -> BrokerResult<bool> {
        let Some((info, targets)) = self.next_approvals().status_with_targets(request_id) else {
            return Ok(false);
        };
        if info.status != NextApprovalStatus::Pending {
            return Ok(false);
        }
        let effective_targets = if targets.is_empty() {
            vec![NextApprovalTarget {
                vault_id: info.vault_id,
                entry_id: info.entry_id,
                entry_title: info.entry_title.clone(),
                origins: info.origins.clone(),
                executable_name: info.executable_name.clone(),
                consumer_id: info.consumer_id.clone(),
            }]
        } else {
            targets
        };

        let now_unix = now_unix_secs() as i64;
        match decision {
            NextApprovalDecision::AllowOnce => {
                let decided = self.next_approvals().decide(request_id, true).is_some();
                if decided {
                    self.notify_state_changed();
                }
                Ok(decided)
            }
            NextApprovalDecision::AllowSession {
                session_token,
                ttl_secs,
            } => {
                {
                    let mut rules = self.lock_rules();
                    for target in &effective_targets {
                        rules.add_session_grant(
                            &session_token,
                            target.vault_id,
                            target.entry_id,
                            &target.entry_title,
                            info.tier,
                            target.origins.clone(),
                            target.executable_name.clone(),
                            target.consumer_id.clone(),
                            now_unix,
                            ttl_secs,
                        )?;
                    }
                }
                let decided = self.next_approvals().decide(request_id, true).is_some();
                if decided {
                    self.notify_state_changed();
                }
                Ok(decided)
            }
            NextApprovalDecision::AlwaysAllow => {
                {
                    let mut rules = self.lock_rules();
                    for target in &effective_targets {
                        rules.add_saved_rule(SavedRule {
                            id: Uuid::new_v4(),
                            vault_uuid: target.vault_id,
                            entry_uuid: target.entry_id,
                            entry_title: target.entry_title.clone(),
                            tier: info.tier,
                            origins: target.origins.clone(),
                            executable_name: target.executable_name.clone(),
                            consumer_id: target.consumer_id.clone(),
                            created_at: now_unix,
                            enabled: true,
                        })?;
                    }
                }
                let decided = self.next_approvals().decide(request_id, true).is_some();
                if decided {
                    self.notify_state_changed();
                }
                Ok(decided)
            }
            NextApprovalDecision::Deny => {
                let decided = self.next_approvals().decide(request_id, false).is_some();
                if decided {
                    self.notify_state_changed();
                }
                Ok(decided)
            }
        }
    }

    /// Dispatches one of the Keeper Next RPC operations (`NEXT_OPERATIONS`).
    pub(crate) async fn handle_next_operation(
        &self,
        op: &str,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        match op {
            "next_search" => self.handle_next_search(obj, attribution, &ctx.caller).await,
            "next_resolve_check" => {
                self.handle_next_resolve_check(obj, attribution, &ctx.caller)
                    .await
            }
            "next_http_request" => {
                self.handle_next_http_request(obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_proxy_run" => {
                self.handle_next_proxy_run(obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_run_command" => {
                self.handle_next_run_command(obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_mint_secret_ref" => {
                self.handle_next_mint_secret_ref(obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_ssh_exec" | "next_ssh_upload" | "next_ssh_download" => {
                self.handle_next_ssh(op, obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_vault_edit" => self.handle_next_vault_edit(obj, attribution, ctx).await,
            "next_approval_status" => self.handle_next_approval_status(obj).await,
            "next_rules_list" => self.handle_next_rules_list(obj).await,
            "next_rules_revoke" => self.handle_next_rules_revoke(obj).await,
            "next_doctor_status" => self.handle_next_doctor_status(obj).await,
            "next_pair_consumer" => {
                self.handle_next_pair_consumer(obj, attribution, ctx, secrets_out)
                    .await
            }
            other => Err(proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsupported broker operation: {other}."),
            )
            .into()),
        }
    }

    fn check_not_paused(&self) -> BrokerResult<()> {
        let state = self.lock_state();
        if state.workspace.paused {
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        Ok(())
    }

    fn resolve_uri_in_workspace(
        &self,
        raw_uri: &str,
    ) -> Result<ResolvedBrokerEntry, ResolveUriError> {
        let parsed = SecretUri::parse(raw_uri.trim())
            .map_err(|e| ResolveUriError::InvalidUri(e.to_string()))?;
        let uri_str = parsed.to_uri_string();
        let state = self.lock_state();
        let ws = &state.workspace;

        match parsed {
            SecretUri::Id {
                vault_id,
                entry_id,
                field,
            } => {
                let reg = ws.registry.get(vault_id).ok_or_else(|| {
                    ResolveUriError::NotFound(format!("Vault {vault_id} not found."))
                })?;
                let Some(snap) = ws.sessions.get(&vault_id) else {
                    return Err(ResolveUriError::VaultLocked {
                        vault_name: reg.name.clone(),
                    });
                };
                let visible_ids: BTreeSet<Uuid> =
                    snap.discovery_entries.iter().map(|e| e.id).collect();
                let entry = snap
                    .entries
                    .iter()
                    .find(|e| e.id == entry_id && !e.agent_denied && visible_ids.contains(&e.id))
                    .ok_or_else(|| {
                        ResolveUriError::NotFound(format!("Entry not found for URI '{uri_str}'."))
                    })?;

                Ok(build_resolved_entry(reg.id, &reg.name, entry, field))
            }
            SecretUri::Path {
                vault: vault_name,
                group_path,
                entry: entry_title,
                field,
            } => {
                let mut regs: Vec<_> = ws
                    .registry
                    .registrations()
                    .iter()
                    .filter(|r| r.name == vault_name)
                    .collect();
                if regs.is_empty() {
                    regs = ws
                        .registry
                        .registrations()
                        .iter()
                        .filter(|r| r.name.eq_ignore_ascii_case(&vault_name))
                        .collect();
                }
                if regs.is_empty() {
                    return Err(ResolveUriError::NotFound(format!(
                        "Vault '{vault_name}' not found."
                    )));
                }
                if regs.len() > 1 {
                    let mut candidates: Vec<String> = regs
                        .iter()
                        .map(|r| format!("vault '{}' ({})", r.name, r.id))
                        .collect();
                    candidates.sort();
                    return Err(ResolveUriError::AmbiguousUri {
                        uri: uri_str,
                        candidates,
                    });
                }
                let reg = regs[0];
                let Some(snap) = ws.sessions.get(&reg.id) else {
                    return Err(ResolveUriError::VaultLocked {
                        vault_name: reg.name.clone(),
                    });
                };
                let visible_ids: BTreeSet<Uuid> =
                    snap.discovery_entries.iter().map(|e| e.id).collect();
                let matches: Vec<_> = snap
                    .entries
                    .iter()
                    .filter(|e| {
                        !e.agent_denied
                            && visible_ids.contains(&e.id)
                            && e.group_path == group_path
                            && e.title == entry_title
                    })
                    .collect();

                match matches.len() {
                    0 => Err(ResolveUriError::NotFound(format!(
                        "Entry not found for URI '{uri_str}'."
                    ))),
                    1 => Ok(build_resolved_entry(reg.id, &reg.name, matches[0], field)),
                    _ => {
                        let mut candidates: Vec<String> = matches
                            .iter()
                            .map(|e| SecretUri::id(reg.id, e.id, field.clone()).to_uri_string())
                            .collect();
                        candidates.sort();
                        Err(ResolveUriError::AmbiguousUri {
                            uri: uri_str,
                            candidates,
                        })
                    }
                }
            }
        }
    }

    async fn fetch_resolved_secret(
        &self,
        resolved: &ResolvedBrokerEntry,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Zeroizing<Vec<u8>>> {
        let provider = self.vault_provider();
        let bytes = match &resolved.field {
            SecretField::Password => {
                let payload = provider
                    .get_secret(
                        resolved.vault_id,
                        resolved.entry_id,
                        SecretPurpose::Password,
                    )
                    .await?;
                match payload {
                    SecretPayload::Password { password, .. } => {
                        let s = password.as_str().to_owned();
                        secrets_out.push(Zeroizing::new(s.clone()));
                        Zeroizing::new(s.into_bytes())
                    }
                    _ => {
                        return Err(proto_err(
                            ErrorCode::Unavailable,
                            "Unexpected vault secret payload for password.",
                        )
                        .into());
                    }
                }
            }
            SecretField::Username => Zeroizing::new(resolved.username.as_bytes().to_vec()),
            SecretField::Url => Zeroizing::new(resolved.url.as_bytes().to_vec()),
            SecretField::Totp => {
                let payload = provider
                    .get_secret(resolved.vault_id, resolved.entry_id, SecretPurpose::Totp)
                    .await?;
                match payload {
                    SecretPayload::Totp {
                        totp_secret,
                        settings,
                    } => {
                        let totp_res = if totp_secret.as_str().starts_with("otpauth://") {
                            entry_totp(Some(totp_secret.as_str()), None, None, None, None)
                        } else {
                            let raw_settings = settings
                                .as_ref()
                                .map(|s| format!("{};{}", s.period, s.digits));
                            entry_totp(
                                None,
                                None,
                                Some(totp_secret.as_str()),
                                raw_settings.as_deref(),
                                None,
                            )
                        };
                        let (code, _) = totp_res.map_err(|_| {
                            proto_err(
                                ErrorCode::Unavailable,
                                "Entry does not have a valid TOTP configuration.",
                            )
                        })?;
                        secrets_out.push(code.clone());
                        Zeroizing::new(code.as_bytes().to_vec())
                    }
                    _ => {
                        return Err(proto_err(
                            ErrorCode::Unavailable,
                            "Unexpected vault secret payload for TOTP.",
                        )
                        .into());
                    }
                }
            }
            SecretField::Attr(name) => {
                let payload = provider
                    .get_secret(
                        resolved.vault_id,
                        resolved.entry_id,
                        SecretPurpose::CustomAttribute { name: name.clone() },
                    )
                    .await?;
                match payload {
                    SecretPayload::CustomAttribute { value, .. } => {
                        let s = value.as_str().to_owned();
                        secrets_out.push(Zeroizing::new(s.clone()));
                        Zeroizing::new(s.into_bytes())
                    }
                    _ => {
                        return Err(proto_err(
                            ErrorCode::Unavailable,
                            "Unexpected vault secret payload for custom attribute.",
                        )
                        .into());
                    }
                }
            }
            SecretField::File(name) => {
                let payload = provider
                    .get_secret(
                        resolved.vault_id,
                        resolved.entry_id,
                        SecretPurpose::Attachment { name: name.clone() },
                    )
                    .await?;
                match payload {
                    SecretPayload::Attachment { data_base64, .. } => {
                        let raw = decode_base64(data_base64.as_str()).map_err(|_| {
                            proto_err(
                                ErrorCode::InvalidResponse,
                                "Corrupted attachment base64 from vault provider.",
                            )
                        })?;
                        if let Ok(text) = std::str::from_utf8(&raw) {
                            secrets_out.push(Zeroizing::new(text.to_owned()));
                        }
                        Zeroizing::new(raw)
                    }
                    _ => {
                        return Err(proto_err(
                            ErrorCode::Unavailable,
                            "Unexpected vault secret payload for attachment.",
                        )
                        .into());
                    }
                }
            }
        };
        Ok(bytes)
    }

    fn evaluate_unmatched_targets(
        &self,
        tier: RuleTier,
        deduped: &[AuthTargetSpec],
        session_token: Option<&str>,
    ) -> BrokerResult<Vec<AuthTargetSpec>> {
        let now_unix = now_unix_secs() as i64;
        let settings = {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            state.workspace.settings.clone()
        };

        // Tier 4 edits NEVER auto-approve via SavedRules or SessionGrants.
        if tier == RuleTier::Tier4Edit {
            return Ok(deduped.to_vec());
        }

        let mut unmatched = Vec::new();
        let mut rules = self.lock_rules();
        for target in deduped {
            let mut pre_authorized = true;
            let target_consumer_id = if tier == RuleTier::Tier3Ref {
                target
                    .consumer_id
                    .as_deref()
                    .or(target.scope_qualifier.as_deref())
            } else {
                None
            };
            if tier.requires_origins() {
                if target.origins.is_empty() {
                    pre_authorized = false;
                } else {
                    for origin in &target.origins {
                        let decision = rules.evaluate(
                            &RuleEvalQuery {
                                vault_uuid: target.vault_id,
                                entry_uuid: target.entry_id,
                                tier,
                                origin: Some(origin.as_str()),
                                executable_name: target.executable_name.as_deref(),
                                consumer_id: target_consumer_id,
                                session_token,
                            },
                            &settings,
                            now_unix,
                        );
                        if decision == RuleDecision::RequiresApproval {
                            pre_authorized = false;
                            break;
                        }
                    }
                }
            } else {
                let decision = rules.evaluate(
                    &RuleEvalQuery {
                        vault_uuid: target.vault_id,
                        entry_uuid: target.entry_id,
                        tier,
                        origin: target.origins.first().map(String::as_str),
                        executable_name: target.executable_name.as_deref(),
                        consumer_id: target_consumer_id,
                        session_token,
                    },
                    &settings,
                    now_unix,
                );
                if decision == RuleDecision::RequiresApproval {
                    pre_authorized = false;
                }
            }
            if !pre_authorized {
                unmatched.push(target.clone());
            }
        }
        Ok(unmatched)
    }

    #[allow(clippy::too_many_arguments)]
    async fn authorize_next_actions(
        &self,
        tier: RuleTier,
        raw_targets: Vec<AuthTargetSpec>,
        session_token: Option<&str>,
        request_id: Option<Uuid>,
        wait_timeout_secs: u64,
        summary: String,
    ) -> BrokerResult<NextAuthOutcome> {
        // Deduplicate `(vault_id, entry_id, sorted_origins, executable_name, consumer_id, scope_qualifier)`
        // targets so multi-field bindings on the same entry (e.g. DB_USER + DB_PASS) share ONE authorization.
        type AuthDedupKey = (
            Uuid,
            Uuid,
            Vec<String>,
            Option<String>,
            Option<String>,
            Option<String>,
        );
        let mut dedup_map: BTreeMap<AuthDedupKey, AuthTargetSpec> = BTreeMap::new();
        for mut t in raw_targets {
            let mut origins_set = BTreeSet::new();
            for o in t.origins.drain(..) {
                origins_set.insert(o);
            }
            t.origins = origins_set.into_iter().collect();
            let key = (
                t.vault_id,
                t.entry_id,
                t.origins.clone(),
                t.executable_name.clone(),
                t.consumer_id.clone(),
                t.scope_qualifier.clone(),
            );
            dedup_map.entry(key).or_insert(t);
        }
        let deduped: Vec<AuthTargetSpec> = dedup_map.into_values().collect();

        // Compute Autonomous Sandbox eligibility ONCE at request level across ALL deduplicated
        // targets so mixed Autonomous + Guarded requests NEVER strip autonomous targets and
        // always present the complete composite JIT Decision Card.
        let all_autonomous = {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            state
                .workspace
                .all_vaults_autonomous(deduped.iter().map(|t| t.vault_id))
        };

        if all_autonomous {
            match tier {
                RuleTier::Tier1Http
                | RuleTier::Tier1Proxy
                | RuleTier::Tier1Ssh
                | RuleTier::Tier4Edit => {
                    return Ok(NextAuthOutcome::Authorized { autonomous: true });
                }
                RuleTier::Tier3Ref => {
                    let all_tier3_allowed = !deduped.is_empty()
                        && deduped.iter().all(|t| {
                            matches!(t.preferred_tier, None | Some(PreferredTier::Broker))
                        });
                    if all_tier3_allowed {
                        return Ok(NextAuthOutcome::Authorized { autonomous: true });
                    }
                    // Entry `keeper.tier` restricts this secret to `proxy` or `run`:
                    // fall through to normal RuleStore + JIT Decision Card (never auto-approve!).
                }
                RuleTier::Tier2Run => {
                    let all_tier2_safe = !deduped.is_empty()
                        && deduped.iter().all(|t| {
                            t.raw_executable.as_deref().is_some_and(|raw_exe| {
                                is_tier2_autonomous_eligible(raw_exe, t.preferred_tier)
                            })
                        });
                    if all_tier2_safe {
                        return Ok(NextAuthOutcome::Authorized { autonomous: true });
                    }
                    // Blocked interpreter, untrusted root, script, or entry `keeper.tier` restriction:
                    // fall through to normal RuleStore + JIT Decision Card (never auto-approve!).
                }
            }
        }

        // 1. Evaluate RuleStore (SessionGrants + SavedRules) for all deduplicated targets.
        let unmatched = self.evaluate_unmatched_targets(tier, &deduped, session_token)?;
        if unmatched.is_empty() {
            return Ok(NextAuthOutcome::Authorized { autonomous: false });
        }

        if self.is_headless_mode() {
            return Err(proto_err(
                ErrorCode::Declined,
                "Interactive approval is unavailable in headless mode",
            )
            .into());
        }

        // 2. Build ONE deterministic composite fingerprint covering ALL unmatched targets
        //    (including `consumer_id` for Tier3Ref and edit digest for Tier4Edit).
        let mut fp_parts = Vec::with_capacity(unmatched.len());
        for t in &unmatched {
            fp_parts.push(format!(
                "{:?}|{}|{}|{}|{}|{}|{}",
                tier,
                t.vault_id,
                t.entry_id,
                t.origins.join(","),
                t.executable_name.as_deref().unwrap_or(""),
                t.consumer_id.as_deref().unwrap_or(""),
                t.scope_qualifier.as_deref().unwrap_or("")
            ));
        }
        fp_parts.sort();
        let fingerprint = sha256_hex(fp_parts.join("\n").as_bytes());
        let approval_targets: Vec<NextApprovalTarget> = unmatched
            .iter()
            .map(|t| NextApprovalTarget {
                vault_id: t.vault_id,
                entry_id: t.entry_id,
                entry_title: t.entry_title.clone(),
                origins: t.origins.clone(),
                executable_name: t.executable_name.clone(),
                consumer_id: t.consumer_id.clone(),
            })
            .collect();
        let wait_dur = Duration::from_secs(wait_timeout_secs.min(MAX_WAIT_TIMEOUT_SECS));

        match self
            .next_approvals()
            .submit_or_wait(
                request_id,
                fingerprint,
                tier,
                approval_targets,
                summary,
                wait_dur,
            )
            .await
        {
            NextWaitOutcome::Approved => {
                self.check_not_paused()?;
                Ok(NextAuthOutcome::Authorized { autonomous: false })
            }
            NextWaitOutcome::AlreadyConsumed => {
                self.check_not_paused()?;
                // Re-evaluate RuleStore in case the owner chose `AlwaysAllow` or `AllowSession`.
                let still_unmatched =
                    self.evaluate_unmatched_targets(tier, &deduped, session_token)?;
                if still_unmatched.is_empty() {
                    Ok(NextAuthOutcome::Authorized { autonomous: false })
                } else {
                    Err(proto_err(
                        ErrorCode::Expired,
                        "The one-time approval was already consumed.",
                    )
                    .into())
                }
            }
            NextWaitOutcome::ScopeMismatch => Err(proto_err(
                ErrorCode::InvalidRequest,
                "request_id does not match the requested authorization scope.",
            )
            .into()),
            NextWaitOutcome::Denied => {
                Err(proto_err(ErrorCode::Declined, "The owner declined the request.").into())
            }
            NextWaitOutcome::Expired => {
                Err(proto_err(ErrorCode::Expired, "The approval request expired.").into())
            }
            NextWaitOutcome::Pending {
                request_id,
                tier,
                summary,
                expires_in_secs,
            } => Ok(NextAuthOutcome::Pending(json!({
                "status": "pending_approval",
                "request_id": request_id.hyphenated().to_string(),
                "tier": tier,
                "summary": summary,
                "expires_in_secs": expires_in_secs,
            }))),
        }
    }

    async fn handle_next_search(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &["version", "operation", "query", "vault", "context", "token"],
        )?;
        self.check_not_paused()?;

        let query = opt_string_field(obj, "query")?
            .map(str::trim)
            .filter(|q| !q.is_empty())
            .map(str::to_lowercase);
        let vault_filter = opt_string_field(obj, "vault")?.map(str::trim);

        let state = self.lock_state();
        let event_id = state.activity.begin(BeginActivity {
            uid: caller.uid,
            os_sid: caller.os_sid.as_deref(),
            context: attribution,
            action: "next_search",
            ..Default::default()
        })?;

        let mut vaults_json = Vec::new();
        let mut results_json = Vec::new();

        for reg in state.workspace.registry.registrations() {
            if let Some(vf) = vault_filter {
                if !reg.name.eq_ignore_ascii_case(vf) && reg.id.hyphenated().to_string() != vf {
                    continue;
                }
            }
            let unlocked = state.workspace.sessions.contains_key(&reg.id);
            vaults_json.push(json!({
                "id": reg.id.hyphenated().to_string(),
                "name": reg.name,
                "unlocked": unlocked,
            }));

            let Some(snap) = state.workspace.sessions.get(&reg.id) else {
                continue;
            };
            let visible_ids: BTreeSet<Uuid> = snap.discovery_entries.iter().map(|e| e.id).collect();
            for entry in &snap.entries {
                if entry.agent_denied || !visible_ids.contains(&entry.id) {
                    continue;
                }
                let human_uri = SecretUri::path(
                    &reg.name,
                    entry.group_path.clone(),
                    entry.title.clone(),
                    SecretField::Password,
                )
                .to_uri_string();
                let id_uri = SecretUri::id(reg.id, entry.id, SecretField::Password).to_uri_string();

                if let Some(ref q) = query {
                    let hay_title = entry.title.to_lowercase();
                    let hay_path = entry.group_path.join("/").to_lowercase();
                    let hay_vault = reg.name.to_lowercase();
                    let hay_url = entry.url.to_lowercase();
                    let hay_uri = human_uri.to_lowercase();
                    if !hay_title.contains(q)
                        && !hay_path.contains(q)
                        && !hay_vault.contains(q)
                        && !hay_url.contains(q)
                        && !hay_uri.contains(q)
                    {
                        continue;
                    }
                }

                let fields = available_fields_for_snapshot_entry(entry);
                results_json.push(json!({
                    "vault_id": reg.id.hyphenated().to_string(),
                    "vault_name": reg.name,
                    "entry_id": entry.id.hyphenated().to_string(),
                    "title": entry.title,
                    "group_path": entry.group_path,
                    "uri": human_uri,
                    "id_uri": id_uri,
                    "fields": fields,
                    "policy_hints": entry.policy_hints,
                }));
            }
        }

        let _ = state
            .activity
            .authorize(event_id, "Zero-approval discovery");
        let _ = state.activity.finish(
            event_id,
            FinishActivity {
                outcome: "Succeeded",
                ..Default::default()
            },
        );

        Ok(json!({
            "vaults": vaults_json,
            "results": results_json,
        }))
    }

    async fn handle_next_resolve_check(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(obj, &["version", "operation", "uri", "context", "token"])?;
        self.check_not_paused()?;

        let raw_uri = req_nonempty_str(obj, "uri")?;
        let state = self.lock_state();
        let event_id = state.activity.begin(BeginActivity {
            uid: caller.uid,
            os_sid: caller.os_sid.as_deref(),
            context: attribution,
            action: "next_resolve_check",
            ..Default::default()
        })?;
        drop(state);

        match self.resolve_uri_in_workspace(raw_uri) {
            Ok(resolved) => {
                // Verify the requested field exists on the entry without returning secret bytes.
                let field_exists = match &resolved.field {
                    SecretField::Password => true,
                    SecretField::Username => !resolved.username.is_empty(),
                    SecretField::Url => !resolved.url.is_empty(),
                    SecretField::Totp => resolved.has_totp,
                    SecretField::Attr(k) => resolved
                        .custom_attribute_keys
                        .iter()
                        .any(|existing| existing == k),
                    SecretField::File(f) => resolved.attachments.iter().any(|a| a == f),
                };
                if !field_exists {
                    let state = self.lock_state();
                    let _ = state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: "Failed",
                            detail: Some("Requested field is not present on entry."),
                            ..Default::default()
                        },
                    );
                    return Ok(json!({
                        "ok": false,
                        "error": "field_not_found",
                        "uri": resolved.uri,
                        "id_uri": resolved.id_uri,
                        "field": resolved.field.to_fragment(),
                        "detail": format!("Field '#{}' does not exist on '{}'.", resolved.field, resolved.title),
                    }));
                }

                let state = self.lock_state();
                let _ = state.activity.authorize(event_id, "Resolve check");
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Succeeded",
                        entry: Some(&resolved.entry_id.hyphenated().to_string()),
                        entry_title: Some(&resolved.title),
                        ..Default::default()
                    },
                );
                Ok(json!({
                    "ok": true,
                    "vault_id": resolved.vault_id.hyphenated().to_string(),
                    "vault_name": resolved.vault_name,
                    "entry_id": resolved.entry_id.hyphenated().to_string(),
                    "title": resolved.title,
                    "group_path": resolved.group_path,
                    "uri": resolved.uri,
                    "id_uri": resolved.id_uri,
                    "field": resolved.field.to_fragment(),
                    "policy_hints": resolved.policy_hints,
                }))
            }
            Err(ResolveUriError::VaultLocked { vault_name }) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Vault is locked."),
                        ..Default::default()
                    },
                );
                Ok(json!({
                    "ok": false,
                    "error": "vault_locked",
                    "vault_name": vault_name,
                    "detail": format!("Vault '{vault_name}' is locked. Unlock it in Keeper and retry."),
                }))
            }
            Err(ResolveUriError::AmbiguousUri { uri, candidates }) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Ambiguous URI."),
                        ..Default::default()
                    },
                );
                Ok(json!({
                    "ok": false,
                    "error": "ambiguous_uri",
                    "uri": uri,
                    "candidates": candidates,
                    "detail": "Multiple entries match this URI; use one of the deterministic kp://id/... URIs.",
                }))
            }
            Err(ResolveUriError::NotFound(detail)) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&detail),
                        ..Default::default()
                    },
                );
                Ok(json!({
                    "ok": false,
                    "error": "not_found",
                    "detail": detail,
                }))
            }
            Err(ResolveUriError::InvalidUri(detail)) => {
                Err(proto_err(ErrorCode::InvalidRequest, detail).into())
            }
        }
    }

    async fn handle_next_http_request(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "uri",
                "method",
                "url",
                "auth",
                "headers",
                "json",
                "body",
                "certificate_sha256",
                "allow_redirects",
                "timeout_secs",
                "request_id",
                "wait_timeout_sec",
                "session_token",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let raw_uri = req_nonempty_str(obj, "uri")?;
        let method = req_nonempty_str(obj, "method")?.to_ascii_uppercase();
        let raw_url = req_nonempty_str(obj, "url")?;
        let auth_mode = opt_string_field(obj, "auth")?
            .unwrap_or("bearer")
            .to_ascii_lowercase();
        let allow_redirects = opt_bool_field(obj, "allow_redirects", false)?;
        let cert_sha256 = opt_string_field(obj, "certificate_sha256")?.map(ToOwned::to_owned);
        let timeout_secs = opt_i64_field(obj, "timeout_secs")?
            .map(|v| v.clamp(1, 120) as u64)
            .unwrap_or(NEXT_HTTP_DEFAULT_TIMEOUT_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;

        let headers = parse_string_map(obj.get("headers"))?;
        let json_body = obj.get("json").cloned();
        let raw_body = opt_string_field(obj, "body")?.map(ToOwned::to_owned);

        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;

        // Derive canonical target origin from URL and validate against entry `keeper.origins` if configured.
        let parsed_url = url::Url::parse(raw_url)
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, format!("Invalid URL: {e}")))?;
        let target_origin_raw = format!(
            "{}://{}:{}",
            parsed_url.scheme(),
            parsed_url
                .host_str()
                .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "URL missing host."))?,
            parsed_url
                .port_or_known_default()
                .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "URL missing port."))?
        );
        let target_origin = validate_policy_origin(&target_origin_raw).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsafe or unsupported target origin: {e}"),
            )
        })?;

        if !resolved.policy_hints.allows_origin(&target_origin) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Origin {target_origin} is not permitted by entry's keeper.origins policy."
                ),
            )
            .into());
        }

        let summary = format!(
            "Allow HTTPS-only (secret hidden) {} using '{}' to {}",
            method, resolved.title, target_origin
        );
        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier1Http,
                vec![AuthTargetSpec {
                    vault_id: resolved.vault_id,
                    entry_id: resolved.entry_id,
                    entry_title: resolved.title.clone(),
                    origins: vec![target_origin.clone()],
                    executable_name: None,
                    raw_executable: None,
                    preferred_tier: resolved.policy_hints.tier,
                    consumer_id: None,
                    scope_qualifier: None,
                }],
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state, workspace unlock/deny status, and keeper.origins.
        self.check_not_paused()?;
        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;
        if !resolved.policy_hints.allows_origin(&target_origin) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Origin {target_origin} is not permitted by entry's keeper.origins policy."
                ),
            )
            .into());
        }

        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_http_request",
                destination: Some(&target_origin),
                entry: Some(&resolved.entry_id.hyphenated().to_string()),
                vault: Some(&resolved.vault_name),
                vault_id: Some(&resolved.vault_id.hyphenated().to_string()),
                entry_title: Some(&resolved.title),
                ..Default::default()
            })?;
            let _ = state.activity.authorize_autonomous(
                id,
                if autonomous {
                    "Autonomous sandbox"
                } else {
                    "Tier 1 HTTP"
                },
                autonomous,
            );
            id
        };

        let secret_bytes = self.fetch_resolved_secret(&resolved, secrets_out).await?;
        let secret_str =
            Zeroizing::new(String::from_utf8(secret_bytes.to_vec()).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "HTTP auth secret must be valid UTF-8.",
                )
            })?);

        let auth = match auth_mode.as_str() {
            "bearer" => NextHttpAuth::Bearer {
                secret: secret_str,
                label: resolved.uri.clone(),
            },
            "basic" => NextHttpAuth::Basic {
                username: resolved.username.clone(),
                password: secret_str,
                label: resolved.uri.clone(),
            },
            "template" => NextHttpAuth::Template {
                secret: secret_str,
                username: (!resolved.username.is_empty()).then(|| resolved.username.clone()),
                label: resolved.uri.clone(),
            },
            "none" => NextHttpAuth::None,
            other => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Unsupported auth mode"),
                        ..Default::default()
                    },
                );
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Unsupported auth mode '{other}' (expected bearer, basic, template, or none)."),
                )
                .into());
            }
        };

        let approved_origin =
            ApprovedOrigin::parse(&target_origin, Vec::new(), None, cert_sha256.clone())?;

        let resp = match execute_next_http_request(NextHttpRequest {
            method,
            url: raw_url.to_owned(),
            auth,
            headers,
            json: json_body,
            body: raw_body,
            certificate_sha256: cert_sha256,
            allow_redirects,
            approved_origins: vec![approved_origin],
            timeout_secs,
            max_response_bytes: NEXT_HTTP_MAX_RESPONSE_BYTES,
            trust: self.tls_trust(),
        })
        .await
        {
            Ok(r) => r,
            Err(err) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Tier 1 http_request failed"),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        {
            let state = self.lock_state();
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    detail: Some(&format!("HTTP {}", resp.status)),
                    ..Default::default()
                },
            );
            if resp.redacted_matches > 0 {
                let _ = state.activity.record_security_alert(
                    ctx.caller.uid,
                    ctx.caller.os_sid.as_deref(),
                    attribution,
                    SECURITY_ALERT_REDACTION_TRIGGERED,
                    Some(&target_origin),
                    Some(&resolved.entry_id.hyphenated().to_string()),
                    Some(&resolved.vault_name),
                    Some(&resolved.vault_id.hyphenated().to_string()),
                    Some(&resolved.title),
                    &format!(
                        "Redacted {} secret match(es) from Tier 1 http_request response",
                        resp.redacted_matches
                    ),
                );
            }
        }

        Ok(serde_json::to_value(resp).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_next_proxy_run(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "secrets",
                "command",
                "origins",
                "cwd",
                "extra_env",
                "certificate_sha256",
                "timeout_secs",
                "request_id",
                "wait_timeout_sec",
                "session_token",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let command = parse_string_array(obj.get("command"), "command")?;
        if command.is_empty() {
            return Err(proto_err(ErrorCode::InvalidRequest, "command must not be empty.").into());
        }
        let global_origins = match obj.get("origins") {
            Some(v) => parse_string_array(Some(v), "origins")?,
            None => Vec::new(),
        };
        let cwd = opt_string_field(obj, "cwd")?.map(PathBuf::from);
        let extra_env = parse_string_map(obj.get("extra_env"))?;
        let cert_sha256 = opt_string_field(obj, "certificate_sha256")?.map(ToOwned::to_owned);
        let timeout_secs = opt_i64_field(obj, "timeout_secs")?
            .map(|v| v.clamp(1, 300) as u64)
            .unwrap_or(DEFAULT_PROXY_TIMEOUT_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;

        let secrets_arr = obj
            .get("secrets")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "proxy_run requires a non-empty 'secrets' array.",
                )
            })?;
        if secrets_arr.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "secrets array must not be empty.",
            )
            .into());
        }

        struct PendingProxyBinding {
            env_var: String,
            raw_uri: String,
            resolved: ResolvedBrokerEntry,
            approved_origins: Vec<ApprovedOrigin>,
            canonical_origins: Vec<String>,
        }

        let mut bindings = Vec::with_capacity(secrets_arr.len());
        let mut all_origins = BTreeSet::new();

        for item in secrets_arr {
            let item_obj = item.as_object().ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "Each secrets item must be an object.",
                )
            })?;
            let env_var = req_nonempty_str(item_obj, "env_var")?;
            validate_env_var_name(env_var)?;
            let raw_uri = req_nonempty_str(item_obj, "uri")?;
            let resolved = self
                .resolve_uri_in_workspace(raw_uri)
                .map_err(ResolveUriError::into_protocol)?;

            let item_origins = match item_obj.get("origins") {
                Some(v) => parse_string_array(Some(v), "origins")?,
                None => Vec::new(),
            };
            let raw_origins: Vec<String> = if !item_origins.is_empty() {
                item_origins
            } else if !global_origins.is_empty() {
                global_origins.clone()
            } else if !resolved.policy_hints.origins.is_empty() {
                resolved.policy_hints.origins.clone()
            } else if resolved.policy_hints.origins_configured {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has keeper.origins configured but no valid permitted origins.",
                        resolved.uri
                    ),
                )
                .into());
            } else {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "No approved origins provided for '{}' and entry has no keeper.origins hint.",
                        resolved.uri
                    ),
                )
                .into());
            };

            let mut approved = Vec::with_capacity(raw_origins.len());
            let mut canonical = Vec::with_capacity(raw_origins.len());
            for o in &raw_origins {
                let norm = validate_policy_origin(o).map_err(|e| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        format!("Invalid origin '{o}': {e}"),
                    )
                })?;
                if !resolved.policy_hints.allows_origin(&norm) {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!("Origin {norm} is not permitted by entry's keeper.origins policy."),
                    )
                    .into());
                }
                approved.push(ApprovedOrigin::parse(
                    &norm,
                    Vec::new(),
                    None,
                    cert_sha256.clone(),
                )?);
                all_origins.insert(norm.clone());
                canonical.push(norm);
            }

            bindings.push(PendingProxyBinding {
                env_var: env_var.to_owned(),
                raw_uri: raw_uri.to_owned(),
                resolved,
                approved_origins: approved,
                canonical_origins: canonical,
            });
        }

        // Deduplicate and authorize all bindings atomically under ONE composite JIT ticket!
        let exe_name = keeper_policy::normalize_executable_name(&command[0]);
        let auth_targets: Vec<AuthTargetSpec> = bindings
            .iter()
            .map(|b| AuthTargetSpec {
                vault_id: b.resolved.vault_id,
                entry_id: b.resolved.entry_id,
                entry_title: b.resolved.title.clone(),
                origins: b.canonical_origins.clone(),
                executable_name: exe_name.clone(),
                raw_executable: Some(command[0].clone()),
                preferred_tier: b.resolved.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            })
            .collect();
        let distinct_titles: Vec<String> = bindings
            .iter()
            .map(|b| b.resolved.title.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let origins_preview = all_origins.iter().cloned().collect::<Vec<_>>().join(", ");
        let summary = format!(
            "Allow Proxy-only (secret hidden) use of '{}' to {} via '{}'",
            distinct_titles.join(", "),
            origins_preview,
            exe_name.as_deref().unwrap_or(&command[0])
        );
        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier1Proxy,
                auth_targets,
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state, workspace unlock/deny status, and origins.
        self.check_not_paused()?;
        for b in &mut bindings {
            let refreshed = self
                .resolve_uri_in_workspace(&b.raw_uri)
                .map_err(ResolveUriError::into_protocol)?;
            for norm in &b.canonical_origins {
                if !refreshed.policy_hints.allows_origin(norm) {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!("Origin {norm} is not permitted by entry's keeper.origins policy."),
                    )
                    .into());
                }
            }
            b.resolved = refreshed;
        }

        let _slot = self.try_acquire_command_slot()?;
        let primary = &bindings[0].resolved;
        let origins_joined = all_origins.into_iter().collect::<Vec<_>>().join(", ");
        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_proxy_run",
                destination: Some(&origins_joined),
                entry: Some(&primary.entry_id.hyphenated().to_string()),
                vault: Some(&primary.vault_name),
                vault_id: Some(&primary.vault_id.hyphenated().to_string()),
                entry_title: Some(&primary.title),
                ..Default::default()
            })?;
            let _ = state.activity.authorize_autonomous(
                id,
                if autonomous {
                    "Autonomous sandbox"
                } else {
                    "Tier 1 Proxy"
                },
                autonomous,
            );
            id
        };

        let mut mappings = Vec::with_capacity(bindings.len());
        for b in &bindings {
            let secret_bytes = self.fetch_resolved_secret(&b.resolved, secrets_out).await?;
            let secret_str =
                Zeroizing::new(String::from_utf8(secret_bytes.to_vec()).map_err(|_| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        "Proxy secret value must be valid UTF-8.",
                    )
                })?);
            mappings.push(ProxySecretMapping {
                env_var: b.env_var.clone(),
                label: b.resolved.uri.clone(),
                secret: secret_str,
                username: (!b.resolved.username.is_empty()).then(|| b.resolved.username.clone()),
                approved_origins: b.approved_origins.clone(),
            });
        }

        let res = match run_proxy_command(ProxyRunSpec {
            command,
            cwd,
            secrets: mappings,
            extra_env,
            timeout_secs,
            trust: self.tls_trust(),
        })
        .await
        {
            Ok(r) => r,
            Err(err) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Tier 1 proxy_run failed"),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        {
            let state = self.lock_state();
            let finish_outcome = if res.timed_out {
                "TimedOut"
            } else if res.exit_code == Some(0) {
                "Succeeded"
            } else {
                "Failed"
            };
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: finish_outcome,
                    detail: Some(&format!("exit_code={:?}", res.exit_code)),
                    ..Default::default()
                },
            );
            if res.exfil_blocked_count > 0 {
                let detail = res
                    .exfil_events
                    .first()
                    .map(|e| e.reason.as_str())
                    .unwrap_or("Tier 1 proxy blocked placeholder exfiltration attempt");
                let _ = state.activity.record_security_alert(
                    ctx.caller.uid,
                    ctx.caller.os_sid.as_deref(),
                    attribution,
                    SECURITY_ALERT_EXFIL_BLOCKED,
                    Some(&origins_joined),
                    Some(&primary.entry_id.hyphenated().to_string()),
                    Some(&primary.vault_name),
                    Some(&primary.vault_id.hyphenated().to_string()),
                    Some(&primary.title),
                    detail,
                );
            }
            if res.redacted_matches > 0 {
                let _ = state.activity.record_security_alert(
                    ctx.caller.uid,
                    ctx.caller.os_sid.as_deref(),
                    attribution,
                    SECURITY_ALERT_REDACTION_TRIGGERED,
                    Some(&origins_joined),
                    Some(&primary.entry_id.hyphenated().to_string()),
                    Some(&primary.vault_name),
                    Some(&primary.vault_id.hyphenated().to_string()),
                    Some(&primary.title),
                    &format!(
                        "Redacted {} secret match(es) during Tier 1 proxy_run",
                        res.redacted_matches
                    ),
                );
            }
        }

        Ok(serde_json::to_value(res).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_next_run_command(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "command",
                "env",
                "files",
                "stdin_uri",
                "cwd",
                "extra_env",
                "timeout_secs",
                "request_id",
                "wait_timeout_sec",
                "session_token",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let command = parse_string_array(obj.get("command"), "command")?;
        if command.is_empty() {
            return Err(proto_err(ErrorCode::InvalidRequest, "command must not be empty.").into());
        }
        let cwd = opt_string_field(obj, "cwd")?.map(PathBuf::from);
        let extra_env = parse_string_map(obj.get("extra_env"))?;
        let timeout_secs = opt_i64_field(obj, "timeout_secs")?
            .map(|v| v.clamp(1, 300) as u64)
            .unwrap_or(DEFAULT_RUN_TIMEOUT_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;

        let env_specs = parse_var_uri_list(obj.get("env"), "env")?;
        let file_specs = parse_file_uri_list(obj.get("files"))?;
        let stdin_uri = opt_string_field(obj, "stdin_uri")?.map(ToOwned::to_owned);

        let file_vars: Vec<String> = file_specs.iter().map(|(v, _, _)| v.clone()).collect();
        // Fast-fail exfil guardrail before approval or secret fetch!
        check_exfil_guardrail(&command, &file_vars, &[])?;

        let mut resolved_env = Vec::with_capacity(env_specs.len());
        for (var, uri) in env_specs {
            validate_env_var_name(&var)?;
            let r = self
                .resolve_uri_in_workspace(&uri)
                .map_err(ResolveUriError::into_protocol)?;
            if r.policy_hints.has_malformed_origins() {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has malformed keeper.origins policy; failing closed.",
                        r.uri
                    ),
                )
                .into());
            }
            resolved_env.push((var, uri, r));
        }

        let mut resolved_files = Vec::with_capacity(file_specs.len());
        for (var, filename, uri) in file_specs {
            validate_env_var_name(&var)?;
            let r = self
                .resolve_uri_in_workspace(&uri)
                .map_err(ResolveUriError::into_protocol)?;
            if r.policy_hints.has_malformed_origins() {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has malformed keeper.origins policy; failing closed.",
                        r.uri
                    ),
                )
                .into());
            }
            resolved_files.push((var, filename, uri, r));
        }

        let mut resolved_stdin = match stdin_uri {
            Some(ref u) => {
                let r = self
                    .resolve_uri_in_workspace(u)
                    .map_err(ResolveUriError::into_protocol)?;
                if r.policy_hints.has_malformed_origins() {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!(
                            "Entry '{}' has malformed keeper.origins policy; failing closed.",
                            r.uri
                        ),
                    )
                    .into());
                }
                Some((u.clone(), r))
            }
            None => None,
        };

        let mut auth_targets: Vec<AuthTargetSpec> = Vec::new();
        let mut distinct_titles = BTreeSet::new();
        let exe_name = keeper_policy::normalize_executable_name(&command[0]);
        for (_, _, r) in &resolved_env {
            distinct_titles.insert(r.title.clone());
            auth_targets.push(AuthTargetSpec {
                vault_id: r.vault_id,
                entry_id: r.entry_id,
                entry_title: r.title.clone(),
                origins: Vec::new(),
                executable_name: exe_name.clone(),
                raw_executable: Some(command[0].clone()),
                preferred_tier: r.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
        }
        for (_, _, _, r) in &resolved_files {
            distinct_titles.insert(r.title.clone());
            auth_targets.push(AuthTargetSpec {
                vault_id: r.vault_id,
                entry_id: r.entry_id,
                entry_title: r.title.clone(),
                origins: Vec::new(),
                executable_name: exe_name.clone(),
                raw_executable: Some(command[0].clone()),
                preferred_tier: r.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
        }
        if let Some((_, ref r)) = resolved_stdin {
            distinct_titles.insert(r.title.clone());
            auth_targets.push(AuthTargetSpec {
                vault_id: r.vault_id,
                entry_id: r.entry_id,
                entry_title: r.title.clone(),
                origins: Vec::new(),
                executable_name: exe_name.clone(),
                raw_executable: Some(command[0].clone()),
                preferred_tier: r.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
        }
        if auth_targets.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "run_command requires at least one secret via env, files, or stdin_uri.",
            )
            .into());
        }

        let titles_joined = distinct_titles.into_iter().collect::<Vec<_>>().join(", ");
        let summary = format!(
            "Allow Command Runner (process receives secret, output redacted) use of '{}' via '{}'",
            titles_joined,
            exe_name.as_deref().unwrap_or(&command[0])
        );
        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier2Run,
                auth_targets,
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state and re-resolve every workspace URI.
        self.check_not_paused()?;
        for (_, uri, r) in &mut resolved_env {
            *r = self
                .resolve_uri_in_workspace(uri)
                .map_err(ResolveUriError::into_protocol)?;
            if r.policy_hints.has_malformed_origins() {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has malformed keeper.origins policy; failing closed.",
                        r.uri
                    ),
                )
                .into());
            }
        }
        for (_, _, uri, r) in &mut resolved_files {
            *r = self
                .resolve_uri_in_workspace(uri)
                .map_err(ResolveUriError::into_protocol)?;
            if r.policy_hints.has_malformed_origins() {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has malformed keeper.origins policy; failing closed.",
                        r.uri
                    ),
                )
                .into());
            }
        }
        if let Some((ref uri, ref mut r)) = resolved_stdin {
            *r = self
                .resolve_uri_in_workspace(uri)
                .map_err(ResolveUriError::into_protocol)?;
            if r.policy_hints.has_malformed_origins() {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Entry '{}' has malformed keeper.origins policy; failing closed.",
                        r.uri
                    ),
                )
                .into());
            }
        }

        let _slot = self.try_acquire_command_slot()?;
        let primary = resolved_env
            .first()
            .map(|(_, _, r)| r)
            .or_else(|| resolved_files.first().map(|(_, _, _, r)| r))
            .or_else(|| resolved_stdin.as_ref().map(|(_, r)| r))
            .expect("at least one Tier 2 binding");
        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_run_command",
                destination: exe_name.as_deref(),
                entry: Some(&primary.entry_id.hyphenated().to_string()),
                vault: Some(&primary.vault_name),
                vault_id: Some(&primary.vault_id.hyphenated().to_string()),
                entry_title: Some(&primary.title),
                ..Default::default()
            })?;
            let _ = state.activity.authorize_autonomous(
                id,
                if autonomous {
                    "Autonomous sandbox"
                } else {
                    "Tier 2 Command Runner"
                },
                autonomous,
            );
            id
        };

        let mut env_bindings = Vec::with_capacity(resolved_env.len());
        for (var, _, r) in &resolved_env {
            let raw = self.fetch_resolved_secret(r, secrets_out).await?;
            let val = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "Environment variable secret must be valid UTF-8.",
                )
            })?);
            env_bindings.push(SecretEnvBinding {
                var_name: var.clone(),
                label: r.uri.clone(),
                value: val,
                username: (!r.username.is_empty()).then(|| r.username.clone()),
            });
        }

        let mut file_bindings = Vec::with_capacity(resolved_files.len());
        for (idx, (var, filename, _, r)) in resolved_files.iter().enumerate() {
            let raw = self.fetch_resolved_secret(r, secrets_out).await?;
            let fname = filename
                .clone()
                .unwrap_or_else(|| format!("secret-{idx}.dat"));
            file_bindings.push(SecretFileBinding {
                var_name: var.clone(),
                filename: fname,
                label: r.uri.clone(),
                bytes: raw,
                username: (!r.username.is_empty()).then(|| r.username.clone()),
            });
        }

        let stdin_binding = match resolved_stdin {
            Some((_, ref r)) => {
                let raw = self.fetch_resolved_secret(r, secrets_out).await?;
                Some(SecretStdinBinding {
                    label: r.uri.clone(),
                    bytes: raw,
                    username: (!r.username.is_empty()).then(|| r.username.clone()),
                })
            }
            None => None,
        };

        let res = match run_tier2_command(RunCommandSpec {
            command,
            cwd,
            env_secrets: env_bindings,
            extra_env,
            file_secrets: file_bindings,
            stdin_secret: stdin_binding,
            timeout_secs,
        })
        .await
        {
            Ok(r) => r,
            Err(err) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Tier 2 run_command failed"),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        {
            let state = self.lock_state();
            let finish_outcome = if res.timed_out {
                "TimedOut"
            } else if res.exit_code == Some(0) {
                "Succeeded"
            } else {
                "Failed"
            };
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: finish_outcome,
                    detail: Some(&format!("exit_code={:?}", res.exit_code)),
                    ..Default::default()
                },
            );
            if res.redacted_matches > 0 {
                let _ = state.activity.record_security_alert(
                    ctx.caller.uid,
                    ctx.caller.os_sid.as_deref(),
                    attribution,
                    SECURITY_ALERT_REDACTION_TRIGGERED,
                    None,
                    Some(&primary.entry_id.hyphenated().to_string()),
                    Some(&primary.vault_name),
                    Some(&primary.vault_id.hyphenated().to_string()),
                    Some(&primary.title),
                    &format!(
                        "Redacted {} secret match(es) from Tier 2 run_command output",
                        res.redacted_matches
                    ),
                );
            }
        }

        Ok(serde_json::to_value(res).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_next_mint_secret_ref(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "uri",
                "consumer_id",
                "origin",
                "ttl_secs",
                "request_id",
                "wait_timeout_sec",
                "session_token",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let raw_uri = req_nonempty_str(obj, "uri")?;
        let consumer_id = req_nonempty_str(obj, "consumer_id")?;
        let raw_origin = req_nonempty_str(obj, "origin")?;
        let ttl_secs = opt_i64_field(obj, "ttl_secs")?
            .map(|v| v.clamp(1, MAX_SECRET_REF_TTL_SECS as i64) as u64)
            .unwrap_or(DEFAULT_SECRET_REF_TTL_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;

        let consumer_scope = self.registered_consumer_scope(consumer_id).ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Consumer '{consumer_id}' is not registered or has been revoked."),
            )
        })?;

        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;
        let normalized_origin = validate_policy_origin(raw_origin).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Invalid origin '{raw_origin}': {e}"),
            )
        })?;
        if !resolved.policy_hints.allows_origin(&normalized_origin) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Origin {normalized_origin} is not permitted by entry's keeper.origins policy."
                ),
            )
            .into());
        }

        // Pre-wait scope & vault-state gate: AutonomousOnly consumers MUST NEVER queue a JIT
        // Decision Card or mint against a non-autonomous vault.
        {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            if state.workspace.owner_session(resolved.vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            if consumer_scope == ConsumerScope::AutonomousOnly
                && !state.workspace.is_vault_autonomous(resolved.vault_id)
            {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Consumer '{consumer_id}' is scoped to autonomous vaults only and cannot access vault '{}'.",
                        resolved.vault_name
                    ),
                )
                .into());
            }
        }

        let summary = format!(
            "Allow Opaque SecretRef (consumer '{}') for '{}' to {}",
            consumer_id, resolved.title, normalized_origin
        );
        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier3Ref,
                vec![AuthTargetSpec {
                    vault_id: resolved.vault_id,
                    entry_id: resolved.entry_id,
                    entry_title: resolved.title.clone(),
                    origins: vec![normalized_origin.clone()],
                    executable_name: None,
                    raw_executable: None,
                    preferred_tier: resolved.policy_hints.tier,
                    consumer_id: Some(consumer_id.to_owned()),
                    scope_qualifier: Some(consumer_id.to_owned()),
                }],
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state, registered consumer + scope, workspace
        // unlock/deny/autonomous status, and origins before fetching secret bytes.
        let post_scope = self.registered_consumer_scope(consumer_id).ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Consumer '{consumer_id}' is not registered or has been revoked."),
            )
        })?;
        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;
        if !resolved.policy_hints.allows_origin(&normalized_origin) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Origin {normalized_origin} is not permitted by entry's keeper.origins policy."
                ),
            )
            .into());
        }
        {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            if state.workspace.owner_session(resolved.vault_id).is_none() {
                return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
            }
            if post_scope == ConsumerScope::AutonomousOnly
                && !state.workspace.is_vault_autonomous(resolved.vault_id)
            {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Consumer '{consumer_id}' is scoped to autonomous vaults only and cannot access vault '{}'.",
                        resolved.vault_name
                    ),
                )
                .into());
            }
            if autonomous && !state.workspace.is_vault_autonomous(resolved.vault_id) {
                return Err(proto_err(
                    ErrorCode::Declined,
                    "Vault autonomous mode was disabled before minting secretRef.",
                )
                .into());
            }
        }

        let secret_bytes = self.fetch_resolved_secret(&resolved, secrets_out).await?;

        // Final anti-TOCTOU check & mint executed ATOMICALLY under `self.lock_state()` so a
        // concurrent `set_vault_autonomous_mode(..., false)` / `lock_vault` / `set_paused(true)`
        // cannot race with `secret_refs().mint(...)`.
        let state = self.lock_state();
        if state.workspace.paused {
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        if state.workspace.owner_session(resolved.vault_id).is_none() {
            return Err(proto_err(ErrorCode::Unavailable, "Vault is locked.").into());
        }
        let final_scope = self.registered_consumer_scope(consumer_id).ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Consumer '{consumer_id}' is not registered or has been revoked."),
            )
        })?;
        if final_scope == ConsumerScope::AutonomousOnly
            && !state.workspace.is_vault_autonomous(resolved.vault_id)
        {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Consumer '{consumer_id}' is scoped to autonomous vaults only and cannot access vault '{}'.",
                    resolved.vault_name
                ),
            )
            .into());
        }
        if autonomous && !state.workspace.is_vault_autonomous(resolved.vault_id) {
            return Err(proto_err(
                ErrorCode::Declined,
                "Vault autonomous mode was disabled before minting secretRef.",
            )
            .into());
        }
        ScopedBroker::check_entry_origin_policy(
            &state.workspace,
            resolved.vault_id,
            resolved.entry_id,
            Some(&normalized_origin),
        )?;

        let event_id = state.activity.begin(BeginActivity {
            uid: ctx.caller.uid,
            os_sid: ctx.caller.os_sid.as_deref(),
            context: attribution,
            action: "next_mint_secret_ref",
            destination: Some(&normalized_origin),
            entry: Some(&resolved.entry_id.hyphenated().to_string()),
            vault: Some(&resolved.vault_name),
            vault_id: Some(&resolved.vault_id.hyphenated().to_string()),
            entry_title: Some(&resolved.title),
            ..Default::default()
        })?;
        let minted = self
            .secret_refs()
            .mint(
                consumer_id,
                &normalized_origin,
                resolved.vault_id,
                resolved.entry_id,
                resolved.field.clone(),
                secret_bytes,
                ttl_secs,
            )
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        let _ = state.activity.authorize_autonomous(
            event_id,
            if autonomous {
                "Autonomous sandbox"
            } else {
                "Tier 3 SecretRef"
            },
            autonomous,
        );
        let _ = state.activity.finish(
            event_id,
            FinishActivity {
                outcome: "Succeeded",
                detail: Some(&format!(
                    "Minted single-use secretRef for consumer '{consumer_id}'"
                )),
                ..Default::default()
            },
        );

        Ok(serde_json::to_value(minted).map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?)
    }

    async fn handle_next_ssh(
        &self,
        op: &str,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        self.check_not_paused()?;

        let vault_id = req_uuid_field(obj, "vault")?;
        let entry_id = req_uuid_field(obj, "entry")?;
        let raw_origin = req_nonempty_str(obj, "origin")?;
        let dest = Destination::parse_origin(raw_origin, &[Scheme::Ssh])?;
        let origin_url = dest.url();
        let (host, port) = parse_next_ssh_host_port(&origin_url)?;

        let attachment_name = opt_string_field(obj, "attachment")?.map(str::to_owned);
        let requested_host_key = match opt_string_field(obj, "host_key_sha256")? {
            Some(fp) => Some(normalize_ssh_fingerprint_hex(fp).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "host_key_sha256 must be 64 lowercase hex characters or OpenSSH SHA256:<base64>.",
                )
            })?),
            None => None,
        };
        let timeout_secs = match opt_u64_field(obj, "timeout")? {
            Some(t) if (1..=MAX_SSH_TIMEOUT).contains(&t) => t,
            Some(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "timeout must be between 1 and 120 seconds.",
                )
                .into())
            }
            None => 30,
        };
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;

        enum NextSshOp {
            Exec {
                command: String,
                sudo: bool,
                sudo_entry: Option<Uuid>,
            },
            Upload {
                remote_path: String,
                mode: Option<u32>,
                upload_bytes: Vec<u8>,
            },
            Download {
                remote_path: String,
                encoding_base64: bool,
                max_bytes: usize,
            },
        }

        let ssh_op = match op {
            "next_ssh_exec" => {
                reject_unknown_keys(
                    obj,
                    &[
                        "version",
                        "operation",
                        "vault",
                        "entry",
                        "origin",
                        "command",
                        "sudo",
                        "sudo_entry",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "request_id",
                        "wait_timeout_sec",
                        "session_token",
                        "context",
                        "token",
                    ],
                )?;
                let command = req_nonempty_str(obj, "command")?.to_owned();
                if command.contains('\0') {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "SSH command cannot contain null bytes.",
                    )
                    .into());
                }
                let sudo = opt_bool_field(obj, "sudo", false)?;
                let sudo_entry = opt_uuid_field(obj, "sudo_entry")?;
                if sudo_entry.is_some() && !sudo {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "sudo_entry requires sudo: true.",
                    )
                    .into());
                }
                NextSshOp::Exec {
                    command,
                    sudo,
                    sudo_entry,
                }
            }
            "next_ssh_upload" => {
                reject_unknown_keys(
                    obj,
                    &[
                        "version",
                        "operation",
                        "vault",
                        "entry",
                        "origin",
                        "remote_path",
                        "mode",
                        "content_base64",
                        "upload",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "request_id",
                        "wait_timeout_sec",
                        "session_token",
                        "context",
                        "token",
                    ],
                )?;
                let remote_path = req_nonempty_str(obj, "remote_path")?.to_owned();
                let mode =
                    Some(parse_next_octal_mode(opt_string_field(obj, "mode")?)?.unwrap_or(0o600));
                let content_b64 = opt_string_field(obj, "content_base64")?;
                if content_b64.is_some() && ctx.upload.is_some() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Provide either content_base64 or binary upload, not both.",
                    )
                    .into());
                }
                let upload_bytes = if let Some(b) = ctx.upload.clone() {
                    b
                } else if let Some(b64) = content_b64 {
                    let decoded = decode_base64(b64)
                        .map_err(|msg| proto_err(ErrorCode::InvalidRequest, msg))?;
                    if decoded.len() > UPLOAD_LIMIT {
                        return Err(proto_err(
                            ErrorCode::TooLarge,
                            "Decoded upload exceeds upload limit.",
                        )
                        .into());
                    }
                    decoded
                } else {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "next_ssh_upload requires upload or content_base64.",
                    )
                    .into());
                };
                NextSshOp::Upload {
                    remote_path,
                    mode,
                    upload_bytes,
                }
            }
            "next_ssh_download" => {
                reject_unknown_keys(
                    obj,
                    &[
                        "version",
                        "operation",
                        "vault",
                        "entry",
                        "origin",
                        "remote_path",
                        "encoding",
                        "max_bytes",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "request_id",
                        "wait_timeout_sec",
                        "session_token",
                        "context",
                        "token",
                    ],
                )?;
                let remote_path = req_nonempty_str(obj, "remote_path")?.to_owned();
                let encoding_base64 = match opt_string_field(obj, "encoding")? {
                    Some("text") | None => false,
                    Some("base64") => true,
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "encoding must be 'text' or 'base64'.",
                        )
                        .into())
                    }
                };
                let default_max = if encoding_base64 {
                    DEFAULT_SSH_DOWNLOAD_BASE64_BYTES
                } else {
                    DEFAULT_SSH_DOWNLOAD_TEXT_BYTES
                };
                let max_bytes = match opt_u64_field(obj, "max_bytes")? {
                    Some(m) if (1..=MAX_SSH_DOWNLOAD_BYTES as u64).contains(&m) => m as usize,
                    Some(_) => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            format!("max_bytes must be between 1 and {MAX_SSH_DOWNLOAD_BYTES}."),
                        )
                        .into())
                    }
                    None => default_max,
                };
                NextSshOp::Download {
                    remote_path,
                    encoding_base64,
                    max_bytes,
                }
            }
            _ => unreachable!(),
        };

        let entry_uri = SecretUri::id(vault_id, entry_id, SecretField::Password).to_uri_string();
        let resolved = self
            .resolve_uri_in_workspace(&entry_uri)
            .map_err(ResolveUriError::into_protocol)?;
        if !resolved.policy_hints.allows_origin(&origin_url) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!("Origin {origin_url} is not permitted by entry's keeper.origins policy."),
            )
            .into());
        }

        let mut auth_targets = vec![AuthTargetSpec {
            vault_id: resolved.vault_id,
            entry_id: resolved.entry_id,
            entry_title: resolved.title.clone(),
            origins: vec![origin_url.clone()],
            executable_name: None,
            raw_executable: None,
            preferred_tier: resolved.policy_hints.tier,
            consumer_id: None,
            scope_qualifier: None,
        }];
        let sudo_entry_id = match &ssh_op {
            NextSshOp::Exec { sudo_entry, .. } => *sudo_entry,
            _ => None,
        };
        if let Some(seid) = sudo_entry_id {
            let sudo_uri = SecretUri::id(vault_id, seid, SecretField::Password).to_uri_string();
            let sudo_resolved = self
                .resolve_uri_in_workspace(&sudo_uri)
                .map_err(ResolveUriError::into_protocol)?;
            if !sudo_resolved.policy_hints.allows_origin(&origin_url) {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Origin {origin_url} is not permitted by sudo_entry's keeper.origins policy."
                    ),
                )
                .into());
            }
            auth_targets.push(AuthTargetSpec {
                vault_id: sudo_resolved.vault_id,
                entry_id: sudo_resolved.entry_id,
                entry_title: sudo_resolved.title.clone(),
                origins: vec![origin_url.clone()],
                executable_name: None,
                raw_executable: None,
                preferred_tier: sudo_resolved.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
        }

        let summary = match &ssh_op {
            NextSshOp::Exec { sudo, .. } => format!(
                "Allow SSH/SFTP (secret hidden) {} using '{}' on {}",
                if *sudo { "sudo exec" } else { "exec" },
                resolved.title,
                origin_url
            ),
            NextSshOp::Upload { remote_path, .. } => format!(
                "Allow SSH/SFTP (secret hidden) upload to '{}' using '{}' on {}",
                remote_path, resolved.title, origin_url
            ),
            NextSshOp::Download { remote_path, .. } => format!(
                "Allow SSH/SFTP (secret hidden) download from '{}' using '{}' on {}",
                remote_path, resolved.title, origin_url
            ),
        };

        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier1Ssh,
                auth_targets,
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation.
        self.check_not_paused()?;
        let resolved = self
            .resolve_uri_in_workspace(&entry_uri)
            .map_err(ResolveUriError::into_protocol)?;
        if !resolved.policy_hints.allows_origin(&origin_url) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!("Origin {origin_url} is not permitted by entry's keeper.origins policy."),
            )
            .into());
        }
        if let Some(seid) = sudo_entry_id {
            let sudo_uri = SecretUri::id(vault_id, seid, SecretField::Password).to_uri_string();
            let sudo_resolved = self
                .resolve_uri_in_workspace(&sudo_uri)
                .map_err(ResolveUriError::into_protocol)?;
            if !sudo_resolved.policy_hints.allows_origin(&origin_url) {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Origin {origin_url} is not permitted by sudo_entry's keeper.origins policy."
                    ),
                )
                .into());
            }
        }

        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: op,
                destination: Some(&origin_url),
                entry: Some(&resolved.entry_id.hyphenated().to_string()),
                vault: Some(&resolved.vault_name),
                vault_id: Some(&resolved.vault_id.hyphenated().to_string()),
                entry_title: Some(&resolved.title),
                ..Default::default()
            })?;
            let _ = state.activity.authorize_autonomous(
                id,
                if autonomous {
                    "Autonomous sandbox"
                } else {
                    "Tier 1 SSH/SFTP"
                },
                autonomous,
            );
            id
        };

        let secret_material = self
            .load_next_ssh_secret_material(
                vault_id,
                entry_id,
                sudo_entry_id,
                attachment_name,
                secrets_out,
            )
            .await?;

        let pinned_keys: Vec<(String, String)> = requested_host_key
            .into_iter()
            .map(|fp| (origin_url.clone(), fp))
            .collect();
        let tb = self.transport_backend();
        let ssh_res: Result<SshResultResponse, _> = match &ssh_op {
            NextSshOp::Exec { command, sudo, .. } => {
                tb.ssh_exec(SshExecRequest {
                    origin: origin_url.clone(),
                    host,
                    port,
                    command: command.clone(),
                    use_sudo: *sudo,
                    timeout_secs,
                    pinned_host_keys: pinned_keys,
                    secret: secret_material.clone(),
                })
                .await
            }
            NextSshOp::Upload {
                remote_path,
                mode,
                upload_bytes,
            } => {
                tb.ssh_upload(SshUploadRequest {
                    origin: origin_url.clone(),
                    host,
                    port,
                    remote_path: remote_path.clone(),
                    upload_bytes: upload_bytes.clone(),
                    mode: *mode,
                    use_sudo: false,
                    timeout_secs,
                    pinned_host_keys: pinned_keys,
                    secret: secret_material.clone(),
                })
                .await
            }
            NextSshOp::Download {
                remote_path,
                max_bytes,
                ..
            } => {
                tb.ssh_download(SshDownloadRequest {
                    origin: origin_url.clone(),
                    host,
                    port,
                    remote_path: remote_path.clone(),
                    max_bytes: *max_bytes,
                    use_sudo: false,
                    timeout_secs,
                    pinned_host_keys: pinned_keys,
                    secret: secret_material.clone(),
                })
                .await
            }
        };

        let resp = match ssh_res {
            Ok(r) => r,
            Err(err) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Tier 1 SSH/SFTP transport error"),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        let outcome = if resp.exit_code == Some(0) {
            "succeeded"
        } else {
            "failed"
        };
        {
            let state = self.lock_state();
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: if resp.exit_code == Some(0) {
                        "Succeeded"
                    } else {
                        "Failed"
                    },
                    detail: Some(&format!("exit_code={:?}", resp.exit_code)),
                    ..Default::default()
                },
            );
        }

        let borrowed_secrets: Vec<&str> = secrets_out.iter().map(|s| s.as_str()).collect();
        let mut out = Map::new();
        out.insert("outcome".to_owned(), Value::String(outcome.to_owned()));
        match ssh_op {
            NextSshOp::Exec { .. } => {
                let (stdout, out_trunc) =
                    scrub_multiline_output(&resp.stdout, &borrowed_secrets, 65_536);
                let (stderr, err_trunc) =
                    scrub_multiline_output(&resp.stderr, &borrowed_secrets, 65_536);
                out.insert(
                    "exit_code".to_owned(),
                    resp.exit_code
                        .map(|c| Value::Number(c.into()))
                        .unwrap_or(Value::Null),
                );
                out.insert("stdout".to_owned(), Value::String(stdout));
                out.insert("stderr".to_owned(), Value::String(stderr));
                if resp.truncated || out_trunc || err_trunc {
                    out.insert("truncated".to_owned(), Value::Bool(true));
                }
            }
            NextSshOp::Upload {
                remote_path,
                upload_bytes,
                ..
            } => {
                let written = if resp.exit_code == Some(0) {
                    upload_bytes.len()
                } else {
                    0
                };
                out.insert("remote_path".to_owned(), Value::String(remote_path));
                out.insert(
                    "bytes_written".to_owned(),
                    Value::Number((written as u64).into()),
                );
            }
            NextSshOp::Download {
                remote_path,
                encoding_base64,
                max_bytes,
            } => {
                let raw = resp.bytes.unwrap_or_default();
                let local_trunc = raw.len() > max_bytes;
                let slice = if local_trunc {
                    &raw[..max_bytes]
                } else {
                    raw.as_slice()
                };
                let size = slice.len();
                let (content, text_trunc) = if !encoding_base64 {
                    let s = String::from_utf8(slice.to_vec()).map_err(|_| {
                        proto_err(
                            ErrorCode::InvalidResponse,
                            "Downloaded remote file is not valid UTF-8 for text encoding.",
                        )
                    })?;
                    scrub_multiline_output(&s, &borrowed_secrets, max_bytes)
                } else {
                    if contains_forbidden_bytes(slice, &secret_material, None) {
                        return Err(proto_err(
                            ErrorCode::InvalidResponse,
                            "Downloaded binary file contained protected credential material.",
                        )
                        .into());
                    }
                    (encode_base64(slice), false)
                };
                out.insert("remote_path".to_owned(), Value::String(remote_path));
                out.insert(
                    "encoding".to_owned(),
                    Value::String(if encoding_base64 { "base64" } else { "text" }.to_owned()),
                );
                out.insert("size".to_owned(), Value::Number((size as u64).into()));
                out.insert("content".to_owned(), Value::String(content));
                if resp.truncated || local_trunc || text_trunc {
                    out.insert("truncated".to_owned(), Value::Bool(true));
                }
            }
        }
        Ok(Value::Object(out))
    }

    async fn load_next_ssh_secret_material(
        &self,
        vault_id: Uuid,
        entry_id: Uuid,
        sudo_entry_id: Option<Uuid>,
        attachment_name: Option<String>,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<SecretMaterial> {
        let vp = self.vault_provider();
        let view = vp.read_entry_view(vault_id, entry_id).await?;
        let payload = vp
            .get_secret(
                vault_id,
                entry_id,
                SecretPurpose::SshCredentials {
                    sudo_entry_id,
                    attachment_name,
                },
            )
            .await?;

        let creds = match payload {
            SecretPayload::SshCredentials(c) => c,
            _ => {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    "Unexpected SSH secret payload type.",
                )
                .into())
            }
        };

        let push_lines = |out: &mut Vec<Zeroizing<String>>, v: &str| {
            if v.is_empty() {
                return;
            }
            out.push(Zeroizing::new(v.to_owned()));
            if v.contains('\n') || v.contains('\r') {
                for line in v.lines() {
                    let t = line.trim();
                    if t.len() >= 4 && !t.starts_with("-----BEGIN ") && !t.starts_with("-----END ")
                    {
                        out.push(Zeroizing::new(t.to_owned()));
                    }
                }
            }
        };

        let pw = Zeroizing::new(creds.password.as_str().to_owned());
        push_lines(secrets_out, pw.as_str());
        let priv_key = creds.private_key.map(|k| {
            let z = Zeroizing::new(k.as_str().to_owned());
            push_lines(secrets_out, z.as_str());
            z
        });
        let sudo_pw = creds.sudo_password.map(|sp| {
            let z = Zeroizing::new(sp.as_str().to_owned());
            push_lines(secrets_out, z.as_str());
            z
        });

        let mut custom_attributes = BTreeMap::new();
        for attr_name in &view.custom_attribute_keys {
            if let Ok(SecretPayload::CustomAttribute { name, value }) = vp
                .get_secret(
                    vault_id,
                    entry_id,
                    SecretPurpose::CustomAttribute {
                        name: attr_name.clone(),
                    },
                )
                .await
            {
                let z = Zeroizing::new(value.as_str().to_owned());
                push_lines(secrets_out, z.as_str());
                custom_attributes.insert(name, z);
            }
        }

        if let Some(sudo_z) = sudo_pw {
            custom_attributes.insert("sudo_password".to_owned(), sudo_z);
        }

        let forbidden: Vec<String> = secrets_out
            .iter()
            .filter(|s| !s.is_empty())
            .map(|s| s.as_str().to_owned())
            .collect();
        let ssh_passphrase = if priv_key.is_some() && !pw.is_empty() {
            Some(pw.clone())
        } else {
            None
        };

        Ok(SecretMaterial {
            username: creds.username,
            password: pw,
            url: view.url,
            totp_code: None,
            custom_attributes,
            ssh_private_key: priv_key,
            ssh_passphrase,
            forbidden_variants: forbidden,
        })
    }

    async fn handle_next_vault_edit(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "request",
                "request_id",
                "wait_timeout_sec",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let req_val = obj
            .get("request")
            .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "request is required."))?;
        let raw_json = serde_json::to_string(req_val)
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid edit request JSON."))?;
        // Strictly validates keys, field limits, and Policy Integrity Invariant (agent:deny / keeper.origins / keeper.tier immutable!).
        let edit_req = EditPolicy::parse_request_json(&raw_json)?;
        if edit_req.password_source == Some(PasswordSource::Owner) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "next_vault_edit requires password_source 'generate'; use request_edit for owner-supplied passwords",
            )
            .into());
        }
        let (_, edit_digest) = EditPolicy::canonical_digest(&edit_req)?;

        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);

        let validate_edit_target = || -> BrokerResult<(String, String)> {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            let reg = state
                .workspace
                .registry
                .get(edit_req.vault)
                .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "Vault not found."))?;
            let Some(snap) = state.workspace.sessions.get(&edit_req.vault) else {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    format!(
                        "Vault '{}' is locked. Unlock it in Keeper and retry.",
                        reg.name
                    ),
                )
                .into());
            };
            let denied_groups = denied_group_ids_for_snapshot(snap);
            if let Some(pid) = edit_req.parent {
                if denied_groups.contains(&pid) {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Target parent group is not accessible to agents.",
                    )
                    .into());
                }
                let Some(parent_group) = snap.groups.iter().find(|g| g.id == pid) else {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Target parent group not found.",
                    )
                    .into());
                };
                if matches!(
                    edit_req.operation,
                    EditOperation::CreateEntry | EditOperation::MoveEntry
                ) && parent_group.parent.is_none()
                {
                    return Err(proto_err(
                        ErrorCode::ChooseEntryGroup,
                        "Agents cannot place entries directly in the vault root group.",
                    )
                    .into());
                }
            }
            if let Some(gid) = edit_req.group {
                if denied_groups.contains(&gid) {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Target group is not accessible to agents.",
                    )
                    .into());
                }
                let Some(group) = snap.groups.iter().find(|g| g.id == gid) else {
                    return Err(
                        proto_err(ErrorCode::InvalidRequest, "Target group not found.").into(),
                    );
                };
                if group.parent.is_none() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Agents cannot modify or recycle the vault root group.",
                    )
                    .into());
                }
                if edit_req.operation == EditOperation::RecycleGroup
                    && group_subtree_has_denied(snap, gid, &denied_groups)?
                {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        "This group contains protected items that agents cannot remove.",
                    )
                    .into());
                }
            }
            let target_title = if let Some(eid) = edit_req.entry {
                let visible_ids: BTreeSet<Uuid> =
                    snap.discovery_entries.iter().map(|e| e.id).collect();
                let entry = snap
                    .entries
                    .iter()
                    .find(|e| {
                        e.id == eid
                            && !e.agent_denied
                            && !e.policy_hints.agent_denied
                            && !denied_groups.contains(&e.group)
                            && visible_ids.contains(&e.id)
                    })
                    .ok_or_else(|| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            "Target entry not found or not accessible to agents.",
                        )
                    })?;
                entry.title.clone()
            } else {
                edit_req
                    .fields
                    .get("title")
                    .or_else(|| edit_req.fields.get("name"))
                    .cloned()
                    .unwrap_or_else(|| edit_req.operation.as_str().to_owned())
            };
            Ok((reg.name.clone(), target_title))
        };

        let (vault_name, target_title) = validate_edit_target()?;
        let target_entry_id = edit_req
            .entry
            .or(edit_req.group)
            .or(edit_req.parent)
            .unwrap_or(Uuid::nil());
        let summary = format!(
            "Approve Tier 4 vault edit ({}) on '{}' in vault '{}'",
            edit_req.operation.as_str(),
            target_title,
            vault_name
        );

        // Tier 4 edits queue for explicit one-time owner approval via NextApprovalQueue on Guarded
        // vaults, or auto-approve on Autonomous Sandbox vaults (preserving Policy Integrity,
        // agent:deny, RecycleGroup subtree protection, and rejecting PasswordSource::Owner).
        let autonomous = match self
            .authorize_next_actions(
                RuleTier::Tier4Edit,
                vec![AuthTargetSpec {
                    vault_id: edit_req.vault,
                    entry_id: target_entry_id,
                    entry_title: target_title.clone(),
                    origins: Vec::new(),
                    executable_name: None,
                    raw_executable: None,
                    preferred_tier: None,
                    consumer_id: None,
                    scope_qualifier: Some(edit_digest),
                }],
                None,
                request_id,
                wait_timeout_sec,
                summary,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation before mutating vault!
        let (vault_name, target_title) = validate_edit_target()?;
        let spec = edit_request_to_vault_spec(&edit_req, None)?;

        let event_id = {
            let state = self.lock_state();
            let entry_id_str = edit_req.entry.map(|id| id.hyphenated().to_string());
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_vault_edit",
                destination: Some(edit_req.operation.as_str()),
                entry: entry_id_str.as_deref(),
                vault: Some(&vault_name),
                vault_id: Some(&edit_req.vault.hyphenated().to_string()),
                entry_title: Some(&target_title),
                ..Default::default()
            })?;
            let _ = state.activity.authorize_autonomous(
                id,
                if autonomous {
                    "Autonomous sandbox"
                } else {
                    "Tier 4 Vault Edit"
                },
                autonomous,
            );
            id
        };

        let mut gate = || true;
        let outcome = match self
            .vault_provider()
            .apply_edit_staged(edit_req.vault, edit_req.id, &spec, &mut gate)
            .await
        {
            Ok(o) => o,
            Err(err) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some("Vault edit commit failed"),
                        ..Default::default()
                    },
                );
                return Err(err.into());
            }
        };

        let result_id = match edit_req.operation {
            EditOperation::CreateEntry | EditOperation::CreateGroup => {
                Some(outcome.id.hyphenated().to_string())
            }
            _ => None,
        };
        self.apply_post_edit_workspace_sync(edit_req.vault, outcome)?;

        {
            let state = self.lock_state();
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    detail: Some(edit_req.operation.as_str()),
                    ..Default::default()
                },
            );
        }

        let mut resp = Map::new();
        resp.insert(
            "id".to_owned(),
            Value::String(edit_req.id.hyphenated().to_string()),
        );
        resp.insert("status".to_owned(), Value::String("applied".to_owned()));
        if let Some(res) = result_id {
            resp.insert("result".to_owned(), Value::String(res));
        }
        Ok(Value::Object(resp))
    }

    async fn handle_next_approval_status(&self, obj: &Map<String, Value>) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &["version", "operation", "request_id", "context", "token"],
        )?;
        self.check_not_paused()?;
        let request_id = opt_uuid_field(obj, "request_id")?.ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                "request_id UUID is required for next_approval_status.",
            )
        })?;
        match self.next_approvals().status(request_id) {
            Some((info, expires_in_secs)) => Ok(json!({
                "request_id": info.request_id.hyphenated().to_string(),
                "status": info.status.as_str(),
                "tier": info.tier,
                "summary": info.summary,
                "expires_in_secs": expires_in_secs,
            })),
            None => Ok(json!({
                "request_id": request_id.hyphenated().to_string(),
                "status": "not_found",
                "expires_in_secs": 0,
            })),
        }
    }

    async fn handle_next_rules_list(&self, obj: &Map<String, Value>) -> BrokerResult<Value> {
        reject_unknown_keys(obj, &["version", "operation", "context", "token"])?;
        self.check_not_paused()?;
        let now_unix = now_unix_secs() as i64;
        let rules = self.lock_rules();
        let saved: Vec<Value> = rules
            .saved_rules()
            .iter()
            .map(|r| {
                json!({
                    "id": r.id.hyphenated().to_string(),
                    "vault_uuid": r.vault_uuid.hyphenated().to_string(),
                    "entry_uuid": r.entry_uuid.hyphenated().to_string(),
                    "entry_title": r.entry_title,
                    "tier": r.tier,
                    "origins": r.origins,
                    "executable_name": r.executable_name,
                    "consumer_id": r.consumer_id,
                    "created_at": r.created_at,
                    "enabled": r.enabled,
                    "summary": r.summary(),
                })
            })
            .collect();
        let active_sessions = rules.active_session_grants(now_unix).len();
        Ok(json!({
            "saved_rules": saved,
            "active_session_grants": active_sessions,
        }))
    }

    async fn handle_next_rules_revoke(&self, obj: &Map<String, Value>) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &["version", "operation", "rule_id", "context", "token"],
        )?;
        self.check_not_paused()?;
        let rule_id = opt_uuid_field(obj, "rule_id")?.ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                "rule_id UUID is required for next_rules_revoke.",
            )
        })?;
        let revoked = {
            let mut rules = self.lock_rules();
            rules.remove_saved_rule(rule_id)?
        };
        if revoked {
            self.notify_state_changed();
        }
        Ok(json!({
            "rule_id": rule_id.hyphenated().to_string(),
            "revoked": revoked,
        }))
    }

    /// Read-only `next_doctor_status` handler (EXEMPT from `check_not_paused()`).
    ///
    /// When `workspace.paused == true`, returns ONLY aggregate counts (`vaults: []`) — zero vault
    /// names, IDs, or per-vault flags. When unpaused, returns sanitized lowercase enum
    /// `startup_unlock_status` (`"idle" | "retrying" | "unlocked" | "failed"`) with zero filesystem
    /// paths or raw OS errors.
    async fn handle_next_doctor_status(&self, obj: &Map<String, Value>) -> BrokerResult<Value> {
        reject_unknown_keys(obj, &["version", "operation", "context", "token"])?;
        let state = self.lock_state();
        let ws = &state.workspace;
        let regs = ws.registry.registrations();
        let total_vault_count = regs.len();
        let unlocked_vault_count = regs
            .iter()
            .filter(|r| ws.owner_session(r.id).is_some())
            .count();
        let startup_retrying_count = ws
            .startup_unlock_status
            .values()
            .filter(|s| **s == StartupUnlockStatus::Retrying)
            .count();

        if ws.paused {
            return Ok(json!({
                "agent_paused": true,
                "headless_mode": self.is_headless_mode(),
                "unlocked_vault_count": unlocked_vault_count,
                "total_vault_count": total_vault_count,
                "startup_retrying_count": startup_retrying_count,
                "vaults": [],
            }));
        }

        let vaults: Vec<Value> = regs
            .iter()
            .map(|reg| {
                let unlocked = ws.owner_session(reg.id).is_some();
                let auto_unlock_on_startup = ws.effective_auto_unlock(reg.id);
                let has_saved_password = reg
                    .item
                    .as_deref()
                    .is_some_and(|item| !item.trim().is_empty());
                let startup_unlock_status = ws
                    .startup_unlock_status
                    .get(&reg.id)
                    .copied()
                    .unwrap_or(if unlocked {
                        StartupUnlockStatus::Unlocked
                    } else {
                        StartupUnlockStatus::Idle
                    });
                json!({
                    "id": reg.id.hyphenated().to_string(),
                    "name": reg.name,
                    "unlocked": unlocked,
                    "auto_unlock_on_startup": auto_unlock_on_startup,
                    "autonomous_sandbox": reg.autonomous_sandbox,
                    "has_saved_password": has_saved_password,
                    "startup_unlock_status": startup_unlock_status,
                })
            })
            .collect();

        Ok(json!({
            "agent_paused": false,
            "headless_mode": self.is_headless_mode(),
            "unlocked_vault_count": unlocked_vault_count,
            "total_vault_count": total_vault_count,
            "startup_retrying_count": startup_retrying_count,
            "vaults": vaults,
        }))
    }

    /// Autonomous consumer pairing RPC (`next_pair_consumer`).
    ///
    /// Strictly scoped to [`ConsumerScope::AutonomousOnly`]:
    /// - Requires `!workspace.paused` and at least one unlocked vault with `autonomous_sandbox == true`.
    /// - Rejects collisions with existing in-memory `ConsumerRegistry` entries or persisted
    ///   `ConsumerScope::AllVaults` consumers.
    /// - Enforces pairing-only install-root & anti-symlink/LOLBin validation via
    ///   [`validate_pairable_autonomous_exe_path`].
    /// - Fails closed on audit errors (`begin` + `authorize_autonomous` before persisting; rolls
    ///   back persisted consumer change if `finish` fails).
    /// - On re-pairing an existing `AutonomousOnly` consumer, purges all live unredeemed
    ///   `secretRef` tokens for `consumer_id` and revokes `Tier3Ref` rules if `allowed_exe_path`
    ///   changed.
    async fn handle_next_pair_consumer(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        ctx: &BrokerRequestContext,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &[
                "version",
                "operation",
                "consumer_id",
                "allowed_exe_path",
                "context",
                "token",
            ],
        )?;

        let consumer_id = req_nonempty_str(obj, "consumer_id")?;
        let raw_exe_path = req_nonempty_str(obj, "allowed_exe_path")?;

        let data_dir = {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            let has_unlocked_autonomous = state
                .workspace
                .registry
                .registrations()
                .iter()
                .any(|r| r.autonomous_sandbox && state.workspace.owner_session(r.id).is_some());
            if !has_unlocked_autonomous {
                return Err(proto_err(
                    ErrorCode::Declined,
                    "Autonomous consumer pairing requires at least one unlocked vault in Autonomous Sandbox Mode.",
                )
                .into());
            }
            state.workspace.directory.clone()
        };

        if self.consumers().has_consumer(consumer_id) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Consumer '{consumer_id}' collides with an existing in-memory consumer registration."
                ),
            )
            .into());
        }
        if self.consumer_store().consumer_scope(consumer_id) == Some(ConsumerScope::AllVaults) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Consumer '{consumer_id}' is already paired with all-vaults scope and cannot be modified autonomously."
                ),
            )
            .into());
        }

        let canonical_exe =
            validate_pairable_autonomous_exe_path(raw_exe_path).map_err(map_pair_store_error)?;

        // Fail-closed audit: begin + authorize_autonomous BEFORE persisting consumer state.
        let event_id = {
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            let has_unlocked_autonomous = state
                .workspace
                .registry
                .registrations()
                .iter()
                .any(|r| r.autonomous_sandbox && state.workspace.owner_session(r.id).is_some());
            if !has_unlocked_autonomous {
                return Err(proto_err(
                    ErrorCode::Declined,
                    "Autonomous consumer pairing requires at least one unlocked vault in Autonomous Sandbox Mode.",
                )
                .into());
            }
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_pair_consumer",
                destination: Some(&canonical_exe),
                agent: Some(consumer_id),
                ..Default::default()
            })?;
            state
                .activity
                .authorize_autonomous(id, "Autonomous sandbox consumer pairing", true)?;
            id
        };

        let (summary, consumer_secret, rollback) = match self
            .consumer_store()
            .pair_autonomous_consumer_with_rollback(
                consumer_id,
                std::path::Path::new(&canonical_exe),
            ) {
            Ok(res) => res,
            Err(AutonomousPairError::ScopeConflict(msg)) => {
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Blocked",
                        detail: Some(&msg),
                        ..Default::default()
                    },
                );
                return Err(proto_err(ErrorCode::Declined, msg).into());
            }
            Err(AutonomousPairError::Store(err)) => {
                let msg = err.to_string();
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&msg),
                        ..Default::default()
                    },
                );
                return Err(map_pair_store_error(err));
            }
        };

        // Push `consumer_secret` to `secrets_out` so error-detail scrubbing can never leak it.
        secrets_out.push(consumer_secret.clone());

        let consumer_pipe = match keeper_platform::ipc::default_consumer_endpoint(&data_dir) {
            Ok(ep) => ep,
            Err(err) => {
                let _ = self.consumer_store().rollback_consumer(rollback);
                let msg = format!("Failed resolving consumer pipe endpoint: {err}");
                let state = self.lock_state();
                let _ = state.activity.finish(
                    event_id,
                    FinishActivity {
                        outcome: "Failed",
                        detail: Some(&msg),
                        ..Default::default()
                    },
                );
                return Err(proto_err(ErrorCode::Unavailable, msg).into());
            }
        };

        let detail = if rollback.existed() {
            format!(
                "Rotated autonomous_only consumer '{}' pinned to '{}'",
                summary.consumer_id,
                summary.allowed_exe_path.display()
            )
        } else {
            format!(
                "Paired autonomous_only consumer '{}' pinned to '{}'",
                summary.consumer_id,
                summary.allowed_exe_path.display()
            )
        };
        let finish_res = {
            let state = self.lock_state();
            state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    detail: Some(&detail),
                    ..Default::default()
                },
            )
        };
        if let Err(audit_err) = finish_res {
            // Fail closed: roll back persisted consumer change and never return the secret!
            let _ = self.consumer_store().rollback_consumer(rollback);
            return Err(BrokerError::Policy(audit_err));
        }

        if rollback.existed() {
            self.secret_refs().purge_consumer(&summary.consumer_id);
            if rollback.exe_path_changed(&summary.allowed_exe_path) {
                if let Err(err) = self
                    .lock_rules()
                    .revoke_consumer_rules(&summary.consumer_id)
                {
                    tracing::warn!(
                        consumer_id = %summary.consumer_id,
                        error = %err,
                        "Failed persisting revoked Tier3Ref rules after consumer executable rotation"
                    );
                }
            }
        }
        self.notify_state_changed();

        Ok(json!({
            "consumer_id": summary.consumer_id,
            "consumer_secret": consumer_secret.as_str(),
            "allowed_exe_path": summary.allowed_exe_path.to_string_lossy(),
            "scope": summary.scope,
            "consumer_pipe": consumer_pipe,
            "created_at": summary.created_at,
        }))
    }
}

fn map_pair_store_error(err: ConsumerStoreError) -> BrokerError {
    match err {
        ConsumerStoreError::BlockedExecutable(_) => {
            proto_err(ErrorCode::Declined, err.to_string()).into()
        }
        ConsumerStoreError::InvalidConsumerId(_) | ConsumerStoreError::InvalidConsumerSecret(_) => {
            proto_err(ErrorCode::InvalidRequest, err.to_string()).into()
        }
        ConsumerStoreError::InvalidExePath(msg) => {
            let lower = msg.to_ascii_lowercase();
            let is_policy_denial = lower.contains("must reside under")
                || lower.contains("system32")
                || lower.contains("symlink")
                || lower.contains("reparse")
                || lower.contains("root-owned")
                || lower.contains("writable")
                || lower.contains("alternate data")
                || lower.contains("unc")
                || lower.contains("forbidden");
            let code = if is_policy_denial {
                ErrorCode::Declined
            } else {
                ErrorCode::InvalidRequest
            };
            proto_err(code, msg).into()
        }
        ConsumerStoreError::Storage(msg) => proto_err(ErrorCode::Unavailable, msg).into(),
    }
}

/// Computes the transitive closure of `agent:deny` group UUIDs inside an unlocked vault snapshot.
fn denied_group_ids_for_snapshot(snap: &keeper_policy::UnlockedVaultSnapshot) -> BTreeSet<Uuid> {
    let mut children: BTreeMap<Option<Uuid>, Vec<Uuid>> = BTreeMap::new();
    let mut stack = Vec::new();
    for g in &snap.groups {
        children.entry(g.parent).or_default().push(g.id);
        if g.agent_denied {
            stack.push(g.id);
        }
    }
    let mut denied = BTreeSet::new();
    while let Some(gid) = stack.pop() {
        if denied.insert(gid) {
            if let Some(kids) = children.get(&Some(gid)) {
                stack.extend(kids.iter().copied());
            }
        }
    }
    denied
}

/// Returns `true` when the group subtree rooted at `group_id` contains any `agent:deny` group or
/// any `agent:deny` entry (used to fail closed on `RecycleGroup`).
fn group_subtree_has_denied(
    snap: &keeper_policy::UnlockedVaultSnapshot,
    group_id: Uuid,
    denied_groups: &BTreeSet<Uuid>,
) -> BrokerResult<bool> {
    let mut children: BTreeMap<Option<Uuid>, Vec<Uuid>> = BTreeMap::new();
    for g in &snap.groups {
        children.entry(g.parent).or_default().push(g.id);
    }
    let mut stack = vec![group_id];
    let mut visited = BTreeSet::new();
    while let Some(curr) = stack.pop() {
        if !visited.insert(curr) {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "The vault contains an invalid group hierarchy.",
            )
            .into());
        }
        if denied_groups.contains(&curr) {
            return Ok(true);
        }
        if let Some(kids) = children.get(&Some(curr)) {
            stack.extend(kids.iter().copied());
        }
    }
    for entry in &snap.entries {
        if visited.contains(&entry.group) && (entry.agent_denied || entry.policy_hints.agent_denied)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

const TIER2_BLOCKED_SCRIPT_EXTENSIONS: &[&str] = &[
    ".bat", ".cmd", ".ps1", ".sh", ".vbs", ".js", ".wsf", ".py", ".rb", ".pl",
];

/// Returns `true` when a Tier 2 command (`next_run_command` or legacy `LocalCommand`/
/// `NetworkedCommand`) qualifies for Autonomous Sandbox auto-approval:
/// - Respects `entry.policy_hints.tier` (`None` or `Some(PreferredTier::Run)` only)
/// - Rejects any blocked shell/interpreter (`keeper_policy::is_blocked_tier2_interpreter`) and
///   any script extension (`.bat`, `.cmd`, `.ps1`, `.sh`, etc.)
/// - Resolves strictly inside a non-user-writable trusted root (`TrustedRootConfig` on Windows;
///   root-owned non-group/world-writable system bin roots on Unix).
pub(crate) fn is_tier2_autonomous_eligible(
    raw_executable: &str,
    preferred_tier: Option<PreferredTier>,
) -> bool {
    if !matches!(preferred_tier, None | Some(PreferredTier::Run)) {
        return false;
    }
    is_tier2_autonomous_executable_allowed(raw_executable)
}

/// Validates that `raw_executable` is a non-interpreter binary residing strictly inside a
/// non-user-writable trusted root directory.
pub(crate) fn is_tier2_autonomous_executable_allowed(raw_executable: &str) -> bool {
    let trimmed = raw_executable.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return false;
    }
    let Some(base) = keeper_policy::normalize_executable_name(trimmed) else {
        return false;
    };
    if keeper_policy::is_blocked_tier2_interpreter(&base) {
        return false;
    }
    if TIER2_BLOCKED_SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| base.ends_with(ext))
    {
        return false;
    }

    let Some(candidate) = resolve_executable_candidate(trimmed) else {
        return false;
    };

    #[cfg(windows)]
    {
        use keeper_platform::paths::windows_paths::verify_trusted_executable;
        use keeper_platform::paths::{strip_extended_length_prefix, TrustedRootConfig};

        let Some(cand_str) = candidate.to_str() else {
            return false;
        };
        let normalized_str = cand_str.replace('/', "\\");
        let Ok(clean) = strip_extended_length_prefix(&normalized_str) else {
            return false;
        };
        let roots = TrustedRootConfig::from_env()
            .unwrap_or_else(|_| TrustedRootConfig::default_windows_roots());
        let Ok(verified) = verify_trusted_executable(clean, &roots) else {
            return false;
        };
        let Some(canon_base) = keeper_policy::normalize_executable_name(&verified.canonical_path)
        else {
            return false;
        };
        if keeper_policy::is_blocked_tier2_interpreter(&canon_base) {
            return false;
        }
        if TIER2_BLOCKED_SCRIPT_EXTENSIONS
            .iter()
            .any(|ext| canon_base.ends_with(ext))
        {
            return false;
        }
        true
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        let Ok(canonical) = std::fs::canonicalize(&candidate) else {
            return false;
        };
        let Some(canon_str) = canonical.to_str() else {
            return false;
        };
        let Some(canon_base) = keeper_policy::normalize_executable_name(canon_str) else {
            return false;
        };
        if keeper_policy::is_blocked_tier2_interpreter(&canon_base) {
            return false;
        }
        if TIER2_BLOCKED_SCRIPT_EXTENSIONS
            .iter()
            .any(|ext| canon_base.ends_with(ext))
        {
            return false;
        }
        const UNIX_TRUSTED_ROOTS: &[&str] = &[
            "/usr/bin/",
            "/usr/sbin/",
            "/bin/",
            "/sbin/",
            "/usr/local/bin/",
            "/usr/local/sbin/",
            "/opt/",
        ];
        if !UNIX_TRUSTED_ROOTS
            .iter()
            .any(|root| canon_str.starts_with(root))
        {
            return false;
        }
        let Ok(meta) = std::fs::metadata(&canonical) else {
            return false;
        };
        if !meta.is_file()
            || meta.uid() != 0
            || (meta.mode() & 0o022) != 0
            || (meta.mode() & 0o111) == 0
        {
            return false;
        }
        let mut checked_ancestor = false;
        for ancestor in canonical.ancestors().skip(1) {
            if ancestor.as_os_str().is_empty() {
                continue;
            }
            let Ok(ancestor_meta) = std::fs::metadata(ancestor) else {
                return false;
            };
            if ancestor_meta.uid() != 0 || (ancestor_meta.mode() & 0o022) != 0 {
                return false;
            }
            checked_ancestor = true;
        }
        if !checked_ancestor {
            return false;
        }
        true
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = candidate;
        false
    }
}

fn resolve_executable_candidate(raw: &str) -> Option<PathBuf> {
    if raw.contains('/') || raw.contains('\\') {
        let p = PathBuf::from(raw);
        if p.is_absolute() && p.is_file() {
            return Some(p);
        }
        return None;
    }
    let path_env = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_env) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        #[cfg(windows)]
        {
            let lower = raw.to_ascii_lowercase();
            if lower.ends_with(".exe") || lower.ends_with(".com") {
                let candidate = dir.join(raw);
                if candidate.is_file() {
                    return Some(candidate);
                }
            } else {
                for ext in [".exe", ".com"] {
                    let candidate = dir.join(format!("{raw}{ext}"));
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                }
            }
        }
        #[cfg(not(windows))]
        {
            let candidate = dir.join(raw);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn build_resolved_entry(
    vault_id: Uuid,
    vault_name: &str,
    entry: &keeper_policy::UnlockedEntrySnapshot,
    field: SecretField,
) -> ResolvedBrokerEntry {
    let human_uri = SecretUri::path(
        vault_name,
        entry.group_path.clone(),
        entry.title.clone(),
        field.clone(),
    )
    .to_uri_string();
    let id_uri = SecretUri::id(vault_id, entry.id, field.clone()).to_uri_string();
    ResolvedBrokerEntry {
        vault_id,
        vault_name: vault_name.to_owned(),
        entry_id: entry.id,
        title: entry.title.clone(),
        group_path: entry.group_path.clone(),
        uri: human_uri,
        id_uri,
        field,
        username: entry.username.clone(),
        url: entry.url.clone(),
        has_totp: entry.has_totp,
        custom_attribute_keys: entry.custom_attribute_keys.clone(),
        attachments: entry.attachments.clone(),
        policy_hints: entry.policy_hints.clone(),
    }
}

fn available_fields_for_snapshot_entry(
    entry: &keeper_policy::UnlockedEntrySnapshot,
) -> Vec<String> {
    let mut fields = vec!["password".to_owned()];
    if !entry.username.is_empty() {
        fields.push("username".to_owned());
    }
    if !entry.url.is_empty() {
        fields.push("url".to_owned());
    }
    if entry.has_totp {
        fields.push("totp".to_owned());
    }
    for key in &entry.custom_attribute_keys {
        if !keeper_core::is_immutable_policy_attribute(key)
            && !key.eq_ignore_ascii_case(POLICY_ATTR_ENV_MAP)
        {
            fields.push(format!("attr.{key}"));
        }
    }
    for att in &entry.attachments {
        fields.push(format!("file.{att}"));
    }
    fields
}

fn parse_string_array(val: Option<&Value>, field: &str) -> BrokerResult<Vec<String>> {
    let arr = val.and_then(Value::as_array).ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            format!("'{field}' must be an array of strings."),
        )
    })?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let s = item.as_str().ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("'{field}' items must be strings."),
            )
        })?;
        out.push(s.to_owned());
    }
    Ok(out)
}

fn parse_string_map(val: Option<&Value>) -> BrokerResult<BTreeMap<String, String>> {
    let Some(v) = val else {
        return Ok(BTreeMap::new());
    };
    let obj = v.as_object().ok_or_else(|| {
        proto_err(
            ErrorCode::InvalidRequest,
            "Map field must be a JSON object of string values.",
        )
    })?;
    let mut map = BTreeMap::new();
    for (k, val) in obj {
        let s = val.as_str().ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Map value for '{k}' must be a string."),
            )
        })?;
        map.insert(k.clone(), s.to_owned());
    }
    Ok(map)
}

fn parse_var_uri_list(val: Option<&Value>, field: &str) -> BrokerResult<Vec<(String, String)>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if let Some(obj) = v.as_object() {
        let mut out = Vec::with_capacity(obj.len());
        for (k, uri_val) in obj {
            let u = uri_val.as_str().ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("'{field}.{k}' must be a kp:// URI string."),
                )
            })?;
            out.push((k.clone(), u.to_owned()));
        }
        return Ok(out);
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let item_obj = item.as_object().ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("'{field}' items must be {{var, uri}} objects."),
                )
            })?;
            let var = req_nonempty_str(item_obj, "var")?;
            let uri = req_nonempty_str(item_obj, "uri")?;
            out.push((var.to_owned(), uri.to_owned()));
        }
        return Ok(out);
    }
    Err(proto_err(
        ErrorCode::InvalidRequest,
        format!("'{field}' must be an object or array of {{var, uri}}."),
    )
    .into())
}

fn parse_file_uri_list(val: Option<&Value>) -> BrokerResult<Vec<(String, Option<String>, String)>> {
    let Some(v) = val else {
        return Ok(Vec::new());
    };
    if let Some(obj) = v.as_object() {
        let mut out = Vec::with_capacity(obj.len());
        for (k, uri_val) in obj {
            let u = uri_val.as_str().ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("'files.{k}' must be a kp:// URI string."),
                )
            })?;
            out.push((k.clone(), None, u.to_owned()));
        }
        return Ok(out);
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let item_obj = item.as_object().ok_or_else(|| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "'files' items must be {var, uri, filename?} objects.",
                )
            })?;
            let var = req_nonempty_str(item_obj, "var")?;
            let uri = req_nonempty_str(item_obj, "uri")?;
            let filename = opt_string_field(item_obj, "filename")?.map(ToOwned::to_owned);
            out.push((var.to_owned(), filename, uri.to_owned()));
        }
        return Ok(out);
    }
    Err(proto_err(
        ErrorCode::InvalidRequest,
        "'files' must be an object or array of {var, uri, filename?}.",
    )
    .into())
}

fn parse_next_octal_mode(mode: Option<&str>) -> BrokerResult<Option<u32>> {
    let Some(m) = mode else {
        return Ok(None);
    };
    if !(3..=4).contains(&m.len()) || !m.bytes().all(|b| matches!(b, b'0'..=b'7')) {
        return Err(proto_err(
            ErrorCode::InvalidRequest,
            "mode must be a 3 or 4 digit octal string.",
        )
        .into());
    }
    u32::from_str_radix(m, 8)
        .map(Some)
        .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid file mode.").into())
}

fn parse_next_ssh_host_port(origin: &str) -> BrokerResult<(String, u16)> {
    let rest = origin
        .strip_prefix("ssh://")
        .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "Invalid ssh:// origin."))?;
    let host_port = rest.split('/').next().unwrap_or("");
    if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((h, after)) = bracketed.split_once(']') else {
            return Err(
                proto_err(ErrorCode::InvalidRequest, "Invalid IPv6 host in origin.").into(),
            );
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid SSH port."))?
        } else {
            22
        };
        return Ok((h.to_owned(), port));
    }
    if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| proto_err(ErrorCode::InvalidRequest, "Invalid SSH port."))?;
        Ok((h.to_owned(), port))
    } else {
        Ok((host_port.to_owned(), 22))
    }
}
