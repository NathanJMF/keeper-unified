//! Keeper Next broker RPC handlers, bounded JIT approval queue (`request_id` deduplication),
//! `kp://` URI resolution over unlocked vaults, and security alert recording.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use chrono::Utc;
use keeper_core::origin::{Destination, Scheme};
use keeper_core::protocol::{ErrorCode, MAX_SSH_TIMEOUT, UPLOAD_LIMIT};
use keeper_core::remote::{
    sanitize_remote_label, validate_remote_alias, RemoteJitDecision, RemotePromptApprovedPayload,
    RemotePromptCreateRequest, RemotePromptKindSpec, RemotePromptPollResponse, RemotePromptSource,
    REMOTE_LONG_POLL_MAX_SECS, REMOTE_PROTOCOL_VERSION,
};
use keeper_core::scrub::scrub_multiline_output;
use keeper_core::totp::entry_totp;
use keeper_core::uri::{
    sanitize_agent_display_text, validate_credential_field_name, validate_group_path,
    validate_policy_origin, validate_prompt_origin, EntryPolicyHints, EphemeralSecretUri,
    PreferredTier, SecretField, SecretUri, Tier1SecretUri, KP_EPH_URI_SCHEME, POLICY_ATTR_ENV_MAP,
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
use keeper_transports::remote_client::{
    cancel_remote_prompt, create_remote_prompt, poll_remote_prompt, RemoteClientConfig,
    RemoteClientError,
};
use keeper_transports::runner::{
    check_exfil_guardrail, run_tier2_command, validate_env_var_name, RunCommandSpec,
    SecretEnvBinding, SecretFileBinding, SecretStdinBinding, DEFAULT_RUN_TIMEOUT_SECS,
};
use keeper_transports::ssh::{contains_forbidden_bytes, normalize_ssh_fingerprint_hex};
use keeper_vault::{SecretPayload, SecretPurpose, SecretText};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::{watch, Notify};
use tokio::time::timeout;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::consumers::{
    validate_pairable_autonomous_exe_path, AutonomousPairError, ConsumerScope, ConsumerStoreError,
};
use crate::ephemeral::{EphemeralError, EphemeralKind, EPHEMERAL_SECRET_TTL_SECS};
use crate::error::{BrokerError, BrokerResult};
use crate::prompts::{
    generate_retrieval_nonce, sha256_nonce, EnqueuedRemotePrompt, EphemeralSecretPromptSpec,
    OwnerPromptError, OwnerPromptOutcome, OwnerPromptSpec, OwnerPromptStatusLookup,
    OwnerPromptWaitResult, RemoteCancelResult, RemoteEnqueueError, RemotePromptPollResult,
    RemoteReturnSlots, RemoteSlotTakeResult, VaultCredentialPromptSpec,
    MAX_PENDING_REMOTE_PROMPTS_GLOBAL, MAX_PENDING_REMOTE_PROMPTS_PER_PAIRING,
    OWNER_PROMPT_DEFAULT_WAIT_SECS, OWNER_PROMPT_MAX_WAIT_SECS, REMOTE_RETURN_SLOT_TTL_SECS,
};
use crate::remote_users::RemoteUserError;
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
    "next_vault_reload",
    "next_doctor_status",
    "next_pair_consumer",
    "next_request_vault_credential",
    "next_prompt_ephemeral_secret",
];

/// Lifetime of a pending JIT Decision Card in [`NextApprovalQueue`] (5 minutes).
pub const NEXT_APPROVAL_TTL_SECS: u64 = 300;
/// Default bounded JIT wait timeout per agent RPC call (45 seconds).
pub const DEFAULT_WAIT_TIMEOUT_SECS: u64 = 45;
/// Maximum allowed bounded JIT wait timeout per agent RPC call (120 seconds).
pub const MAX_WAIT_TIMEOUT_SECS: u64 = 120;
/// Maximum allowed TTL (in seconds) for an ephemeral session grant approved via Remote JIT (1 hour).
pub const MAX_REMOTE_SESSION_TTL_SECS: u64 = 3600;
/// Default TTL (in seconds) for a remote `AllowSession` decision when Receiver omits `session_ttl_secs`.
const DEFAULT_REMOTE_SESSION_TTL_SECS: u64 = 3600;

fn default_true_bool() -> bool {
    true
}

/// Maps wire tier string (from `RemotePromptKindSpec::JitApproval`) to [`RuleTier`].
pub(crate) fn parse_remote_rule_tier(raw: &str) -> Option<RuleTier> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tier1_http" => Some(RuleTier::Tier1Http),
        "tier1_proxy" => Some(RuleTier::Tier1Proxy),
        "tier1_ssh" => Some(RuleTier::Tier1Ssh),
        "tier2_run" => Some(RuleTier::Tier2Run),
        "tier3_ref" => Some(RuleTier::Tier3Ref),
        "tier4_edit" => Some(RuleTier::Tier4Edit),
        _ => None,
    }
}

fn rule_tier_wire_code(tier: RuleTier) -> &'static str {
    match tier {
        RuleTier::Tier1Http => "tier1_http",
        RuleTier::Tier1Proxy => "tier1_proxy",
        RuleTier::Tier1Ssh => "tier1_ssh",
        RuleTier::Tier2Run => "tier2_run",
        RuleTier::Tier3Ref => "tier3_ref",
        RuleTier::Tier4Edit => "tier4_edit",
    }
}

fn rule_tier_wire_group(tier: RuleTier) -> &'static str {
    match tier {
        RuleTier::Tier1Http | RuleTier::Tier1Proxy | RuleTier::Tier1Ssh => "tier1",
        RuleTier::Tier2Run => "tier2",
        RuleTier::Tier3Ref => "tier3",
        RuleTier::Tier4Edit => "tier4",
    }
}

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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_source: Option<RemotePromptSource>,
    #[serde(default)]
    pub remote_return_mode: bool,
    #[serde(default = "default_true_bool")]
    pub can_always_allow: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_rule_preview: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_tier_group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_tier_label: Option<String>,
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

pub(crate) struct ApprovalStatusSnapshot {
    pub info: NextPendingApproval,
    pub targets: Vec<NextApprovalTarget>,
    pub remote_pairing_id: Option<Uuid>,
    pub remote_nonce_sha256: Option<[u8; 32]>,
}

struct NextApprovalEntry {
    info: NextPendingApproval,
    targets: Vec<NextApprovalTarget>,
    fingerprint: String,
    expires_at: Instant,
    consumed: bool,
    notify: Arc<Notify>,
    remote_pairing_id: Option<Uuid>,
    remote_client_request_id: Option<Uuid>,
    remote_nonce_sha256: Option<[u8; 32]>,
    remote_consumed: bool,
}

enum RemoteApprovalPollCheck {
    Ready(RemotePromptPollResult),
    Wait(std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>),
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

    /// Looks up status metadata for `request_id` (local tickets only for agent `approval_status`).
    pub fn status(&self, request_id: Uuid) -> Option<(NextPendingApproval, u64)> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard
            .get(&request_id)
            .filter(|e| !e.info.remote_return_mode)
            .map(|e| {
                let rem = e
                    .expires_at
                    .checked_duration_since(now)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                (e.info.clone(), rem)
            })
    }

    pub(crate) fn status_with_targets(&self, request_id: Uuid) -> Option<ApprovalStatusSnapshot> {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard.get(&request_id).map(|e| ApprovalStatusSnapshot {
            info: e.info.clone(),
            targets: e.targets.clone(),
            remote_pairing_id: e.remote_pairing_id,
            remote_nonce_sha256: e.remote_nonce_sha256,
        })
    }

    /// Returns `(pending_for_pairing, pending_global_remote)` counts for remote JIT approvals.
    pub fn pending_remote_counts(&self, pairing_id: Uuid) -> (usize, usize) {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        let mut per_pairing = 0usize;
        let mut global = 0usize;
        for entry in guard.values() {
            if entry.info.remote_return_mode
                && entry.info.status == NextApprovalStatus::Pending
                && entry.expires_at > now
            {
                global += 1;
                if entry.remote_pairing_id == Some(pairing_id) {
                    per_pairing += 1;
                }
            }
        }
        (per_pairing, global)
    }

    /// Returns `true` if `request_id` exists in this queue as a remote-return JIT approval.
    pub fn has_remote_ticket(&self, request_id: Uuid) -> bool {
        self.entries
            .lock()
            .get(&request_id)
            .is_some_and(|e| e.info.remote_return_mode)
    }

    /// Returns `true` if a pending remote JIT approval already exists for `(pairing_id, client_request_id)`.
    pub fn has_remote_client_request(&self, pairing_id: Uuid, client_request_id: Uuid) -> bool {
        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        guard.values().any(|e| {
            e.info.remote_return_mode
                && e.remote_pairing_id == Some(pairing_id)
                && e.remote_client_request_id == Some(client_request_id)
                && e.info.status == NextApprovalStatus::Pending
                && e.expires_at > now
        })
    }

    /// Enqueues a remote-return JIT approval ticket on the Receiver, strictly forcing
    /// `can_always_allow = false` (no permanent/autonomous rules can ever be granted remotely).
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_remote_jit_approval(
        &self,
        pairing_id: Uuid,
        client_request_id: Option<Uuid>,
        remote_source: RemotePromptSource,
        tier: RuleTier,
        tier_group: String,
        tier_label: String,
        summary: String,
        rule_preview: String,
        origins: Vec<String>,
        executable_name: Option<String>,
        consumer_id: Option<String>,
        ttl: Duration,
    ) -> Result<EnqueuedRemotePrompt, RemoteEnqueueError> {
        let effective_ttl = ttl.clamp(
            Duration::from_secs(1),
            Duration::from_secs(NEXT_APPROVAL_TTL_SECS),
        );
        let now = Instant::now();
        let now_utc = Utc::now();
        let now_unix = now_utc.timestamp();
        let fingerprint = sha256_hex(
            format!(
                "remote-jit|{:?}|{}|{}|{}|{}|{}",
                tier,
                summary,
                rule_preview,
                origins.join(","),
                executable_name.as_deref().unwrap_or(""),
                consumer_id.as_deref().unwrap_or("")
            )
            .as_bytes(),
        );

        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);

        if let Some(req_id) = client_request_id {
            if let Some(existing) = guard.values_mut().find(|e| {
                e.info.remote_return_mode
                    && e.remote_pairing_id == Some(pairing_id)
                    && e.remote_client_request_id == Some(req_id)
            }) {
                if existing.fingerprint != fingerprint {
                    return Err(RemoteEnqueueError::Conflict(
                        "client_request_id already used for a different remote JIT approval"
                            .to_owned(),
                    ));
                }
                if existing.info.status == NextApprovalStatus::Pending && existing.expires_at > now
                {
                    let (nonce, nonce_hash) = generate_retrieval_nonce();
                    existing.remote_nonce_sha256 = Some(nonce_hash);
                    let rem = existing.expires_at.saturating_duration_since(now);
                    let expires_at = now_utc
                        + chrono::Duration::from_std(rem)
                            .unwrap_or_else(|_| chrono::Duration::seconds(0));
                    return Ok(EnqueuedRemotePrompt {
                        prompt_id: existing.info.request_id,
                        retrieval_nonce: nonce,
                        expires_at,
                        newly_enqueued: false,
                    });
                }
                return Err(RemoteEnqueueError::Conflict(
                    "client_request_id has already been decided or expired".to_owned(),
                ));
            }
        }

        let mut per_pairing = 0usize;
        let mut global_remote = 0usize;
        for entry in guard.values() {
            if entry.info.remote_return_mode
                && entry.info.status == NextApprovalStatus::Pending
                && entry.expires_at > now
            {
                global_remote += 1;
                if entry.remote_pairing_id == Some(pairing_id) {
                    per_pairing += 1;
                }
            }
        }
        if per_pairing >= MAX_PENDING_REMOTE_PROMPTS_PER_PAIRING
            || global_remote >= MAX_PENDING_REMOTE_PROMPTS_GLOBAL
        {
            return Err(RemoteEnqueueError::CapExceeded);
        }

        let request_id = Uuid::new_v4();
        let (retrieval_nonce, nonce_sha256) = generate_retrieval_nonce();
        let expires_at_utc = now_utc
            + chrono::Duration::from_std(effective_ttl)
                .unwrap_or_else(|_| chrono::Duration::seconds(NEXT_APPROVAL_TTL_SECS as i64));

        guard.insert(
            request_id,
            NextApprovalEntry {
                info: NextPendingApproval {
                    request_id,
                    tier,
                    summary,
                    vault_id: Uuid::nil(),
                    entry_id: Uuid::nil(),
                    entry_title: remote_source.pairing_label.clone(),
                    origins,
                    executable_name,
                    consumer_id,
                    status: NextApprovalStatus::Pending,
                    expires_at_unix: now_unix + effective_ttl.as_secs() as i64,
                    remote_source: Some(remote_source),
                    remote_return_mode: true,
                    can_always_allow: false,
                    remote_rule_preview: (!rule_preview.is_empty()).then_some(rule_preview),
                    remote_tier_group: (!tier_group.is_empty()).then_some(tier_group),
                    remote_tier_label: (!tier_label.is_empty()).then_some(tier_label),
                },
                targets: Vec::new(),
                fingerprint,
                expires_at: now + effective_ttl,
                consumed: false,
                notify: Arc::new(Notify::new()),
                remote_pairing_id: Some(pairing_id),
                remote_client_request_id: client_request_id,
                remote_nonce_sha256: Some(nonce_sha256),
                remote_consumed: false,
            },
        );

        Ok(EnqueuedRemotePrompt {
            prompt_id: request_id,
            retrieval_nonce,
            expires_at: expires_at_utc,
            newly_enqueued: true,
        })
    }

    /// Long-polls a remote JIT approval up to `wait_secs.min(REMOTE_LONG_POLL_MAX_SECS)` seconds.
    pub async fn poll_remote_jit_approval(
        &self,
        slots: &RemoteReturnSlots,
        request_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
        wait_secs: u64,
    ) -> RemotePromptPollResult {
        let clamped_wait = Duration::from_secs(wait_secs.min(REMOTE_LONG_POLL_MAX_SECS));
        let supplied_hash = sha256_nonce(retrieval_nonce);

        let notified_opt = {
            let now = Instant::now();
            let mut guard = self.entries.lock();
            Self::prune_locked(&mut guard, now);
            match Self::check_remote_approval_locked(
                &mut guard,
                slots,
                request_id,
                pairing_id,
                retrieval_nonce,
                &supplied_hash,
                !clamped_wait.is_zero(),
            ) {
                RemoteApprovalPollCheck::Ready(res) => return res,
                RemoteApprovalPollCheck::Wait(notified) => Some(notified),
            }
        };

        if let Some(notified) = notified_opt {
            let _ = timeout(clamped_wait, notified).await;
        }

        let now = Instant::now();
        let mut guard = self.entries.lock();
        Self::prune_locked(&mut guard, now);
        match Self::check_remote_approval_locked(
            &mut guard,
            slots,
            request_id,
            pairing_id,
            retrieval_nonce,
            &supplied_hash,
            false,
        ) {
            RemoteApprovalPollCheck::Ready(res) => res,
            RemoteApprovalPollCheck::Wait(_) => RemotePromptPollResult::Pending,
        }
    }

    fn check_remote_approval_locked(
        guard: &mut HashMap<Uuid, NextApprovalEntry>,
        slots: &RemoteReturnSlots,
        request_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
        supplied_hash: &[u8; 32],
        enable_wait: bool,
    ) -> RemoteApprovalPollCheck {
        let Some(entry) = guard.get_mut(&request_id) else {
            return RemoteApprovalPollCheck::Ready(RemotePromptPollResult::NotFound);
        };
        if !entry.info.remote_return_mode || entry.remote_pairing_id != Some(pairing_id) {
            return RemoteApprovalPollCheck::Ready(RemotePromptPollResult::NotFound);
        }
        let Some(expected_hash) = entry.remote_nonce_sha256 else {
            return RemoteApprovalPollCheck::Ready(RemotePromptPollResult::NotFound);
        };
        if !bool::from(expected_hash.ct_eq(supplied_hash)) {
            return RemoteApprovalPollCheck::Ready(RemotePromptPollResult::WrongNonce);
        }

        match entry.info.status {
            NextApprovalStatus::Pending => {
                if enable_wait {
                    let mut notified = Box::pin(Arc::clone(&entry.notify).notified_owned());
                    notified.as_mut().enable();
                    RemoteApprovalPollCheck::Wait(notified)
                } else {
                    RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Pending)
                }
            }
            NextApprovalStatus::Approved => {
                if entry.remote_consumed {
                    return RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Gone);
                }
                match slots.take(request_id, pairing_id, retrieval_nonce) {
                    RemoteSlotTakeResult::Taken(payload) => {
                        entry.remote_consumed = true;
                        entry.consumed = true;
                        RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Approved(payload))
                    }
                    RemoteSlotTakeResult::Expired => {
                        entry.remote_consumed = true;
                        RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Expired)
                    }
                    RemoteSlotTakeResult::NotFound => {
                        entry.remote_consumed = true;
                        RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Gone)
                    }
                    RemoteSlotTakeResult::WrongAuth => {
                        RemoteApprovalPollCheck::Ready(RemotePromptPollResult::WrongNonce)
                    }
                }
            }
            NextApprovalStatus::Denied => RemoteApprovalPollCheck::Ready(
                RemotePromptPollResult::Denied(Some("Declined by remote owner".to_owned())),
            ),
            NextApprovalStatus::Expired => {
                if entry.remote_consumed {
                    RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Gone)
                } else {
                    RemoteApprovalPollCheck::Ready(RemotePromptPollResult::Expired)
                }
            }
        }
    }

    /// Cancels a remote JIT approval (`DELETE /api/v1/remote/prompts/{id}`), expiring it and
    /// removing any staged [`RemoteReturnSlots`] payload.
    pub fn cancel_remote_jit_approval(
        &self,
        slots: &RemoteReturnSlots,
        request_id: Uuid,
        pairing_id: Uuid,
        retrieval_nonce: &str,
    ) -> RemoteCancelResult {
        let supplied_hash = sha256_nonce(retrieval_nonce);
        let mut guard = self.entries.lock();
        let Some(entry) = guard.get_mut(&request_id) else {
            return RemoteCancelResult::NotFound;
        };
        if !entry.info.remote_return_mode || entry.remote_pairing_id != Some(pairing_id) {
            return RemoteCancelResult::NotFound;
        }
        let Some(expected_hash) = entry.remote_nonce_sha256 else {
            return RemoteCancelResult::NotFound;
        };
        if !bool::from(expected_hash.ct_eq(&supplied_hash)) {
            return RemoteCancelResult::WrongNonce;
        }
        entry.info.status = NextApprovalStatus::Expired;
        entry.remote_consumed = true;
        slots.remove(request_id);
        entry.notify.notify_waiters();
        RemoteCancelResult::Cancelled
    }

    /// Expires all pending remote JIT approvals and purges any staged [`RemoteReturnSlots`]
    /// entries for them (called on Receiver lock, pause, or shutdown). Local approvals are untouched.
    pub fn expire_all_remote_approvals(&self, slots: &RemoteReturnSlots) -> usize {
        let mut guard = self.entries.lock();
        let mut expired = 0usize;
        for (id, entry) in guard.iter_mut() {
            if entry.info.remote_return_mode {
                if entry.info.status == NextApprovalStatus::Pending {
                    entry.info.status = NextApprovalStatus::Expired;
                    entry.notify.notify_waiters();
                    expired += 1;
                }
                entry.remote_consumed = true;
                slots.remove(*id);
            }
        }
        expired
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
    pub(crate) async fn submit_or_wait<F>(
        &self,
        requested_id: Option<Uuid>,
        fingerprint: String,
        tier: RuleTier,
        targets: Vec<NextApprovalTarget>,
        summary: String,
        wait_timeout: Duration,
        on_enqueued: F,
    ) -> NextWaitOutcome
    where
        F: FnOnce(),
    {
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

        let (request_id, notified, newly_enqueued) = {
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
                    if existing.info.remote_return_mode || existing.fingerprint != fingerprint {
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
                            (req_id, notified, false)
                        }
                    }
                } else if let Some((existing_id, existing_notify)) = guard
                    .values()
                    .find(|e| {
                        !e.info.remote_return_mode
                            && e.info.status == NextApprovalStatus::Pending
                            && e.fingerprint == fingerprint
                            && e.expires_at > now
                    })
                    .map(|e| (e.info.request_id, Arc::clone(&e.notify)))
                {
                    let mut notified = Box::pin(existing_notify.notified_owned());
                    notified.as_mut().enable();
                    (existing_id, notified, false)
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
                                remote_source: None,
                                remote_return_mode: false,
                                can_always_allow: tier != RuleTier::Tier4Edit,
                                remote_rule_preview: None,
                                remote_tier_group: None,
                                remote_tier_label: None,
                            },
                            targets,
                            fingerprint,
                            expires_at: now + Duration::from_secs(NEXT_APPROVAL_TTL_SECS),
                            consumed: false,
                            notify: n,
                            remote_pairing_id: None,
                            remote_client_request_id: None,
                            remote_nonce_sha256: None,
                            remote_consumed: false,
                        },
                    );
                    (new_id, notified, true)
                }
            } else if let Some((existing_id, existing_notify)) = guard
                .values()
                .find(|e| {
                    !e.info.remote_return_mode
                        && e.info.status == NextApprovalStatus::Pending
                        && e.fingerprint == fingerprint
                        && e.expires_at > now
                })
                .map(|e| (e.info.request_id, Arc::clone(&e.notify)))
            {
                // Deduplicate identical concurrent/retried pending approvals!
                let mut notified = Box::pin(existing_notify.notified_owned());
                notified.as_mut().enable();
                (existing_id, notified, false)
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
                            remote_source: None,
                            remote_return_mode: false,
                            can_always_allow: tier != RuleTier::Tier4Edit,
                            remote_rule_preview: None,
                            remote_tier_group: None,
                            remote_tier_label: None,
                        },
                        targets,
                        fingerprint,
                        expires_at: now + Duration::from_secs(NEXT_APPROVAL_TTL_SECS),
                        consumed: false,
                        notify: n,
                        remote_pairing_id: None,
                        remote_client_request_id: None,
                        remote_nonce_sha256: None,
                        remote_consumed: false,
                    },
                );
                (new_id, notified, true)
            }
        };

        // Notify subscribers strictly AFTER dropping the mutex so UI / SSE wakes in <5 ms!
        if newly_enqueued {
            on_enqueued();
        }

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
    blocked_extra_env: bool,
    preferred_tier: Option<PreferredTier>,
    consumer_id: Option<String>,
    scope_qualifier: Option<String>,
}

/// Outcome of [`ScopedBroker::authorize_next_actions`].
pub(crate) enum NextAuthOutcome {
    Authorized { autonomous: bool },
    Pending(Value),
}

/// Kind-specific local context retained by [`RemotePendingRegistry`] while a background task
/// long-polls a paired Remote User Prompt Receiver.
#[derive(Clone)]
pub(crate) enum RemotePendingKind {
    VaultCredential {
        vault_id: Uuid,
        spec: VaultCredentialPromptSpec,
    },
    EphemeralSecret {
        spec: EphemeralSecretPromptSpec,
    },
    JitApproval {
        tier: RuleTier,
        targets: Vec<NextApprovalTarget>,
        session_token: Option<String>,
        summary: String,
    },
}

#[derive(Debug, Clone)]
pub(crate) enum RemotePendingOutcome {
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
    JitApproval,
}

#[derive(Debug, Clone)]
pub(crate) enum RemotePendingState {
    Pending,
    Approved(RemotePendingOutcome),
    Denied(String),
    Expired,
    Failed(ErrorCode, String),
}

pub(crate) enum RemotePendingWaitResult {
    Approved {
        outcome: RemotePendingOutcome,
        routed_to: String,
    },
    AlreadyDelivered,
    ScopeMismatch,
    Denied {
        reason: String,
    },
    Expired,
    Failed(ErrorCode, String),
    Pending {
        request_id: Uuid,
        routed_to: String,
        remaining_sec: u64,
    },
}

pub(crate) enum RemotePendingStatusLookup {
    CallerMismatch,
    Pending {
        remaining_sec: u64,
        routed_to: String,
        tier: Option<RuleTier>,
        summary: Option<String>,
    },
    Denied {
        reason: String,
        routed_to: String,
    },
    Expired,
    AlreadyDelivered,
    Failed {
        code: ErrorCode,
        detail: String,
    },
    ApprovedVault {
        uri: String,
        field_uris: BTreeMap<String, String>,
        group_path: String,
        title: String,
        routed_to: String,
    },
    ApprovedEphemeral {
        ephemeral_ref: String,
        expires_in_sec: u64,
        allowed_origins: Vec<String>,
        routed_to: String,
    },
    ApprovedJit {
        tier: RuleTier,
        summary: String,
        routed_to: String,
    },
}

struct RemotePendingEntry {
    local_request_id: Uuid,
    caller_key: String,
    scope_fingerprint: [u8; 32],
    routed_to: String,
    kind: RemotePendingKind,
    state: RemotePendingState,
    delivered: bool,
    expires_at: Instant,
    notify: Arc<Notify>,
    cancel_tx: watch::Sender<bool>,
}

enum RemoteAttachLookup {
    ExistingPending {
        local_request_id: Uuid,
        notified: std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>,
    },
    Immediate(RemotePendingWaitResult),
    NotFound,
}

/// Broker-side Sender registry tracking in-flight remote prompts and JIT approvals across
/// background long-poll tasks, `wait_timeout_sec: 0` detached polls, `request_id` deduplication,
/// caller binding, and single-delivery result retrieval.
#[derive(Default)]
pub(crate) struct RemotePendingRegistry {
    entries: Mutex<HashMap<Uuid, RemotePendingEntry>>,
}

impl RemotePendingRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn prune_locked(map: &mut HashMap<Uuid, RemotePendingEntry>, now: Instant) -> Vec<Arc<Notify>> {
        let mut to_notify = Vec::new();
        for entry in map.values_mut() {
            if matches!(entry.state, RemotePendingState::Pending) && entry.expires_at <= now {
                entry.state = RemotePendingState::Expired;
                let _ = entry.cancel_tx.send(true);
                to_notify.push(Arc::clone(&entry.notify));
            }
        }
        let hard_cutoff = Duration::from_secs(600);
        map.retain(|_, e| {
            matches!(e.state, RemotePendingState::Pending)
                || now.saturating_duration_since(e.expires_at) < hard_cutoff
        });
        to_notify
    }

    pub(crate) fn prune_expired(&self) -> usize {
        let now = Instant::now();
        let to_notify = {
            let mut guard = self.entries.lock();
            Self::prune_locked(&mut guard, now)
        };
        let count = to_notify.len();
        for n in to_notify {
            n.notify_waiters();
        }
        count
    }

    /// Cancels all currently pending background remote pollers (e.g. during daemon shutdown).
    pub(crate) fn cancel_all(&self) {
        let to_notify = {
            let mut guard = self.entries.lock();
            let mut notifies = Vec::new();
            for entry in guard.values_mut() {
                if matches!(entry.state, RemotePendingState::Pending) {
                    entry.state = RemotePendingState::Expired;
                    let _ = entry.cancel_tx.send(true);
                    notifies.push(Arc::clone(&entry.notify));
                }
            }
            notifies
        };
        for n in to_notify {
            n.notify_waiters();
        }
    }

    fn deliver_outcome_locked(
        entry: &mut RemotePendingEntry,
        outcome: RemotePendingOutcome,
        now: Instant,
    ) -> RemotePendingWaitResult {
        if entry.delivered {
            return RemotePendingWaitResult::AlreadyDelivered;
        }
        if let RemotePendingOutcome::EphemeralSecret { expires_at, .. } = &outcome {
            if *expires_at <= now {
                entry.delivered = true;
                return RemotePendingWaitResult::Expired;
            }
        }
        entry.delivered = true;
        RemotePendingWaitResult::Approved {
            outcome,
            routed_to: entry.routed_to.clone(),
        }
    }

    fn try_attach(
        &self,
        requested_id: Option<Uuid>,
        caller_key: &str,
        scope_fingerprint: [u8; 32],
    ) -> RemoteAttachLookup {
        let now = Instant::now();
        let (res, expired_notifies) = {
            let mut guard = self.entries.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);

            if let Some(req_id) = requested_id {
                if let Some(existing) = guard.get_mut(&req_id) {
                    if existing.caller_key != caller_key
                        || existing.scope_fingerprint != scope_fingerprint
                    {
                        (
                            RemoteAttachLookup::Immediate(RemotePendingWaitResult::ScopeMismatch),
                            expired_notifies,
                        )
                    } else {
                        match existing.state.clone() {
                            RemotePendingState::Approved(outcome) => (
                                RemoteAttachLookup::Immediate(Self::deliver_outcome_locked(
                                    existing, outcome, now,
                                )),
                                expired_notifies,
                            ),
                            RemotePendingState::Denied(reason) => (
                                RemoteAttachLookup::Immediate(RemotePendingWaitResult::Denied {
                                    reason,
                                }),
                                expired_notifies,
                            ),
                            RemotePendingState::Expired => (
                                RemoteAttachLookup::Immediate(RemotePendingWaitResult::Expired),
                                expired_notifies,
                            ),
                            RemotePendingState::Failed(code, msg) => (
                                RemoteAttachLookup::Immediate(RemotePendingWaitResult::Failed(
                                    code, msg,
                                )),
                                expired_notifies,
                            ),
                            RemotePendingState::Pending => {
                                let mut notified =
                                    Box::pin(Arc::clone(&existing.notify).notified_owned());
                                notified.as_mut().enable();
                                (
                                    RemoteAttachLookup::ExistingPending {
                                        local_request_id: req_id,
                                        notified,
                                    },
                                    expired_notifies,
                                )
                            }
                        }
                    }
                } else if let Some((existing_id, existing_notify)) = guard
                    .values()
                    .find(|e| {
                        matches!(e.state, RemotePendingState::Pending)
                            && e.caller_key == caller_key
                            && e.scope_fingerprint == scope_fingerprint
                            && e.expires_at > now
                    })
                    .map(|e| (e.local_request_id, Arc::clone(&e.notify)))
                {
                    let mut notified = Box::pin(existing_notify.notified_owned());
                    notified.as_mut().enable();
                    (
                        RemoteAttachLookup::ExistingPending {
                            local_request_id: existing_id,
                            notified,
                        },
                        expired_notifies,
                    )
                } else {
                    (RemoteAttachLookup::NotFound, expired_notifies)
                }
            } else if let Some((existing_id, existing_notify)) = guard
                .values()
                .find(|e| {
                    matches!(e.state, RemotePendingState::Pending)
                        && e.caller_key == caller_key
                        && e.scope_fingerprint == scope_fingerprint
                        && e.expires_at > now
                })
                .map(|e| (e.local_request_id, Arc::clone(&e.notify)))
            {
                let mut notified = Box::pin(existing_notify.notified_owned());
                notified.as_mut().enable();
                (
                    RemoteAttachLookup::ExistingPending {
                        local_request_id: existing_id,
                        notified,
                    },
                    expired_notifies,
                )
            } else {
                (RemoteAttachLookup::NotFound, expired_notifies)
            }
        };
        for n in expired_notifies {
            n.notify_waiters();
        }
        res
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_new(
        &self,
        local_request_id: Uuid,
        caller_key: String,
        scope_fingerprint: [u8; 32],
        routed_to: String,
        kind: RemotePendingKind,
        expires_at: Instant,
    ) -> (
        std::pin::Pin<Box<tokio::sync::futures::OwnedNotified>>,
        watch::Receiver<bool>,
    ) {
        let notify = Arc::new(Notify::new());
        let mut notified = Box::pin(Arc::clone(&notify).notified_owned());
        notified.as_mut().enable();
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let mut guard = self.entries.lock();
        guard.insert(
            local_request_id,
            RemotePendingEntry {
                local_request_id,
                caller_key,
                scope_fingerprint,
                routed_to,
                kind,
                state: RemotePendingState::Pending,
                delivered: false,
                expires_at,
                notify,
                cancel_tx,
            },
        );
        (notified, cancel_rx)
    }

    fn finish_entry(&self, local_request_id: Uuid, new_state: RemotePendingState) {
        let notify = {
            let mut guard = self.entries.lock();
            if let Some(entry) = guard.get_mut(&local_request_id) {
                if matches!(entry.state, RemotePendingState::Pending) {
                    entry.state = new_state;
                    Some(Arc::clone(&entry.notify))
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

    fn read_after_wait(&self, local_request_id: Uuid) -> RemotePendingWaitResult {
        let now = Instant::now();
        let (res, post_notifies) = {
            let mut guard = self.entries.lock();
            let post_notifies = Self::prune_locked(&mut guard, now);
            let res = match guard.get_mut(&local_request_id) {
                None => RemotePendingWaitResult::Expired,
                Some(entry) => match entry.state.clone() {
                    RemotePendingState::Approved(outcome) => {
                        Self::deliver_outcome_locked(entry, outcome, now)
                    }
                    RemotePendingState::Denied(reason) => {
                        RemotePendingWaitResult::Denied { reason }
                    }
                    RemotePendingState::Expired => RemotePendingWaitResult::Expired,
                    RemotePendingState::Failed(code, msg) => {
                        RemotePendingWaitResult::Failed(code, msg)
                    }
                    RemotePendingState::Pending => {
                        let remaining_sec = entry
                            .expires_at
                            .checked_duration_since(now)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        RemotePendingWaitResult::Pending {
                            request_id: local_request_id,
                            routed_to: entry.routed_to.clone(),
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
        res
    }

    pub(crate) fn status_for_caller(
        &self,
        request_id: Uuid,
        caller_key: &str,
    ) -> Option<RemotePendingStatusLookup> {
        let now = Instant::now();
        let (res, expired_notifies) = {
            let mut guard = self.entries.lock();
            let expired_notifies = Self::prune_locked(&mut guard, now);
            let res = guard.get_mut(&request_id).map(|entry| {
                if entry.caller_key != caller_key {
                    return RemotePendingStatusLookup::CallerMismatch;
                }
                let routed_to = entry.routed_to.clone();
                match &entry.state {
                    RemotePendingState::Pending => {
                        let remaining_sec = entry
                            .expires_at
                            .checked_duration_since(now)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let (tier, summary) = match &entry.kind {
                            RemotePendingKind::JitApproval { tier, summary, .. } => {
                                (Some(*tier), Some(summary.clone()))
                            }
                            _ => (None, None),
                        };
                        RemotePendingStatusLookup::Pending {
                            remaining_sec,
                            routed_to,
                            tier,
                            summary,
                        }
                    }
                    RemotePendingState::Denied(reason) => RemotePendingStatusLookup::Denied {
                        reason: reason.clone(),
                        routed_to,
                    },
                    RemotePendingState::Expired => RemotePendingStatusLookup::Expired,
                    RemotePendingState::Failed(code, detail) => RemotePendingStatusLookup::Failed {
                        code: *code,
                        detail: detail.clone(),
                    },
                    RemotePendingState::Approved(outcome) => match outcome {
                        RemotePendingOutcome::VaultCredential {
                            uri,
                            field_uris,
                            group_path,
                            title,
                        } => {
                            if entry.delivered {
                                return RemotePendingStatusLookup::AlreadyDelivered;
                            }
                            entry.delivered = true;
                            RemotePendingStatusLookup::ApprovedVault {
                                uri: uri.clone(),
                                field_uris: field_uris.clone(),
                                group_path: group_path.clone(),
                                title: title.clone(),
                                routed_to,
                            }
                        }
                        RemotePendingOutcome::EphemeralSecret {
                            ephemeral_ref,
                            expires_at,
                            allowed_origins,
                        } => {
                            if entry.delivered {
                                return RemotePendingStatusLookup::AlreadyDelivered;
                            }
                            let Some(rem) = expires_at.checked_duration_since(now) else {
                                entry.delivered = true;
                                return RemotePendingStatusLookup::Expired;
                            };
                            if rem.is_zero() {
                                entry.delivered = true;
                                return RemotePendingStatusLookup::Expired;
                            }
                            entry.delivered = true;
                            RemotePendingStatusLookup::ApprovedEphemeral {
                                ephemeral_ref: ephemeral_ref.clone(),
                                expires_in_sec: rem.as_secs().max(1),
                                allowed_origins: allowed_origins.clone(),
                                routed_to,
                            }
                        }
                        RemotePendingOutcome::JitApproval => {
                            // Do NOT mark `delivered = true` on `approval_status` for JIT approvals
                            // so the agent can re-submit its tool call with `request_id` and consume
                            // the one-time approval there (matching local NextApprovalQueue).
                            let (tier, summary) = match &entry.kind {
                                RemotePendingKind::JitApproval { tier, summary, .. } => {
                                    (*tier, summary.clone())
                                }
                                _ => (RuleTier::Tier1Http, String::new()),
                            };
                            if entry.delivered {
                                RemotePendingStatusLookup::AlreadyDelivered
                            } else {
                                RemotePendingStatusLookup::ApprovedJit {
                                    tier,
                                    summary,
                                    routed_to,
                                }
                            }
                        }
                    },
                }
            });
            (res, expired_notifies)
        };
        for n in expired_notifies {
            n.notify_waiters();
        }
        res
    }
}

fn local_reported_host() -> String {
    let raw = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "agent-host".to_owned());
    let clean = sanitize_remote_label(&raw, 64);
    if clean.is_empty() {
        "agent-host".to_owned()
    } else {
        clean
    }
}

fn map_remote_client_error_fail_closed(alias: &str, err: RemoteClientError) -> BrokerError {
    match err {
        RemoteClientError::BadRequest(msg) => proto_err(
            ErrorCode::InvalidRequest,
            format!("Remote user '{alias}': {msg}"),
        )
        .into(),
        RemoteClientError::DisallowedIp(ip) => proto_err(
            ErrorCode::InvalidRequest,
            format!("Remote user '{alias}' resolved to disallowed IP address '{ip}'."),
        )
        .into(),
        RemoteClientError::RateLimited => proto_err(
            ErrorCode::Busy,
            format!("Remote user '{alias}' rate limit or pending prompt cap exceeded."),
        )
        .into(),
        RemoteClientError::Unauthorized | RemoteClientError::Forbidden => proto_err(
            ErrorCode::Declined,
            format!("Remote user '{alias}' rejected authentication or nonce."),
        )
        .into(),
        RemoteClientError::PinMismatch => proto_err(
            ErrorCode::Unavailable,
            format!("Remote user '{alias}' TLS certificate pin mismatch."),
        )
        .into(),
        RemoteClientError::TlsError(msg) => proto_err(
            ErrorCode::Unavailable,
            format!("Remote user '{alias}' TLS error: {msg}"),
        )
        .into(),
        other => proto_err(
            ErrorCode::Unavailable,
            format!("Remote user '{alias}' failed closed: {other}"),
        )
        .into(),
    }
}

fn compute_remote_deadline(expires_at_utc: chrono::DateTime<Utc>) -> Instant {
    let delta_secs = (expires_at_utc - Utc::now()).num_seconds().clamp(5, 360) as u64;
    Instant::now() + Duration::from_secs(delta_secs)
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
    /// - For remote-return tickets (`remote_return_mode == true`): strictly rejects `AlwaysAllow`,
    ///   skips Receiver's local `RuleStore`, delivers `AllowOnce` / `AllowSession` into
    ///   [`RemoteReturnSlots`] (or marks `Denied`), and notifies awaiting long-pollers.
    /// - For local tickets:
    ///   - `AllowOnce`: approves the single request.
    ///   - `AllowSession`: creates an ephemeral broker-bound [`keeper_policy::SessionGrant`] and approves.
    ///   - `AlwaysAllow`: persists a [`SavedRule`] (strictly enforcing Tier 2 interpreter guardrail!) and approves.
    ///   - `Deny`: declines the request.
    pub fn decide_next_approval(
        &self,
        request_id: Uuid,
        decision: NextApprovalDecision,
    ) -> BrokerResult<bool> {
        let Some(ApprovalStatusSnapshot {
            info,
            targets,
            remote_pairing_id,
            remote_nonce_sha256,
        }) = self.next_approvals().status_with_targets(request_id)
        else {
            return Ok(false);
        };
        if info.status != NextApprovalStatus::Pending {
            return Ok(false);
        }

        if info.remote_return_mode {
            match decision {
                NextApprovalDecision::AlwaysAllow => {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        "Remote JIT approvals cannot create persistent 'Always allow' rules.",
                    )
                    .into());
                }
                NextApprovalDecision::AllowOnce => {
                    let (Some(pairing_id), Some(nonce_hash)) =
                        (remote_pairing_id, remote_nonce_sha256)
                    else {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "Remote JIT approval is missing pairing metadata.",
                        )
                        .into());
                    };
                    self.remote_return_slots().insert(
                        request_id,
                        pairing_id,
                        nonce_hash,
                        RemotePromptApprovedPayload::JitApproval {
                            decision: RemoteJitDecision::AllowOnce,
                            session_ttl_secs: None,
                        },
                        Duration::from_secs(REMOTE_RETURN_SLOT_TTL_SECS),
                    );
                    let decided = self.next_approvals().decide(request_id, true).is_some();
                    if decided {
                        self.notify_state_changed();
                    } else {
                        self.remote_return_slots().remove(request_id);
                    }
                    return Ok(decided);
                }
                NextApprovalDecision::AllowSession { ttl_secs, .. } => {
                    let (Some(pairing_id), Some(nonce_hash)) =
                        (remote_pairing_id, remote_nonce_sha256)
                    else {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "Remote JIT approval is missing pairing metadata.",
                        )
                        .into());
                    };
                    let clamped_ttl = (ttl_secs.max(1) as u64).min(MAX_REMOTE_SESSION_TTL_SECS);
                    self.remote_return_slots().insert(
                        request_id,
                        pairing_id,
                        nonce_hash,
                        RemotePromptApprovedPayload::JitApproval {
                            decision: RemoteJitDecision::AllowSession,
                            session_ttl_secs: Some(clamped_ttl),
                        },
                        Duration::from_secs(REMOTE_RETURN_SLOT_TTL_SECS),
                    );
                    let decided = self.next_approvals().decide(request_id, true).is_some();
                    if decided {
                        self.notify_state_changed();
                    } else {
                        self.remote_return_slots().remove(request_id);
                    }
                    return Ok(decided);
                }
                NextApprovalDecision::Deny => {
                    self.remote_return_slots().remove(request_id);
                    let decided = self.next_approvals().decide(request_id, false).is_some();
                    if decided {
                        self.notify_state_changed();
                    }
                    return Ok(decided);
                }
            }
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
            "next_vault_reload" => {
                self.handle_next_vault_reload(obj, attribution, &ctx.caller)
                    .await
            }
            "next_approval_status" => self.handle_next_approval_status(obj, ctx).await,
            "next_rules_list" => self.handle_next_rules_list(obj).await,
            "next_rules_revoke" => self.handle_next_rules_revoke(obj).await,
            "next_doctor_status" => self.handle_next_doctor_status(obj).await,
            "next_pair_consumer" => {
                self.handle_next_pair_consumer(obj, attribution, ctx, secrets_out)
                    .await
            }
            "next_request_vault_credential" => {
                self.handle_next_request_vault_credential(obj, attribution, ctx)
                    .await
            }
            "next_prompt_ephemeral_secret" => {
                self.handle_next_prompt_ephemeral_secret(obj, attribution, ctx)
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

    fn check_totp_allowed_for_field(&self, field: &SecretField) -> BrokerResult<()> {
        if matches!(field, SecretField::Totp) {
            let state = self.lock_state();
            if !state.workspace.settings.autofill_totp {
                return Err(proto_err(
                    ErrorCode::Declined,
                    "TOTP autofill is disabled in Keeper settings.",
                )
                .into());
            }
        }
        Ok(())
    }

    fn check_allow_owner_prompts(&self) -> BrokerResult<()> {
        let state = self.lock_state();
        if !state.workspace.settings.allow_owner_prompts {
            return Err(proto_err(
                ErrorCode::Declined,
                "Owner prompts are disabled in Keeper settings.",
            )
            .into());
        }
        Ok(())
    }

    /// Resolves the effective remote user target (`(alias, RemoteClientConfig)`).
    ///
    /// - Explicit `target_user`: validated via `validate_remote_alias` (rejects URLs with
    ///   `InvalidRequest`), looked up in `RemoteUserStore` (unknown or integrity mismatch ->
    ///   `InvalidRequest`, ZERO fallback!).
    /// - Omitted `target_user`: uses `default_target_user` if configured (integrity mismatch ->
    ///   `InvalidRequest`, ZERO fallback!).
    fn resolve_effective_remote_target(
        &self,
        explicit_target_user: Option<&str>,
    ) -> BrokerResult<Option<(String, RemoteClientConfig)>> {
        let store = self.remote_users();
        if let Some(raw_alias) = explicit_target_user {
            let alias = validate_remote_alias(raw_alias).map_err(|err| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid target_user '{raw_alias}': {err}"),
                )
            })?;
            let cfg = store
                .resolve_client_config(&alias)
                .map_err(|err| map_remote_user_store_error(&alias, err))?;
            return Ok(Some((alias, cfg)));
        }

        let Some(default_alias) = store.default_target_user() else {
            return Ok(None);
        };
        let cfg = store
            .resolve_client_config(&default_alias)
            .map_err(|err| map_remote_user_store_error(&default_alias, err))?;
        Ok(Some((default_alias, cfg)))
    }

    /// Resolves and verifies that the Agent VM has an unlocked writable target vault BEFORE
    /// dispatching a remote `request_vault_credential` prompt.
    fn resolve_agent_writable_vault_for_remote(
        &self,
        preferred_vault_id: Option<Uuid>,
    ) -> BrokerResult<Uuid> {
        let state = self.lock_state();
        if state.workspace.paused {
            return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
        }
        let check_writable = |reg: &keeper_policy::Registration| -> bool {
            if state.workspace.owner_session(reg.id).is_none()
                || !self.vault_provider().is_vault_unlocked(reg.id)
            {
                return false;
            }
            if !reg.target.database.as_os_str().is_empty() {
                if let Ok(meta) = std::fs::metadata(&reg.target.database) {
                    if meta.permissions().readonly() {
                        return false;
                    }
                }
            }
            true
        };

        if let Some(vid) = preferred_vault_id {
            let Some(reg) = state.workspace.registry.get(vid) else {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Vault '{vid}' was not found."),
                )
                .into());
            };
            if state.workspace.owner_session(vid).is_none()
                || !self.vault_provider().is_vault_unlocked(vid)
            {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    format!(
                        "Vault '{}' is locked. Unlock it in Keeper and retry.",
                        reg.name
                    ),
                )
                .into());
            }
            if !check_writable(reg) {
                return Err(proto_err(
                    ErrorCode::Unavailable,
                    format!("Vault '{}' is read-only.", reg.name),
                )
                .into());
            }
            return Ok(vid);
        }

        for reg in state.workspace.registry.registrations() {
            if check_writable(reg) {
                return Ok(reg.id);
            }
        }
        Err(proto_err(
            ErrorCode::Unavailable,
            "No unlocked writable vault is available to store the credential. Unlock a vault in Keeper and retry.",
        )
        .into())
    }

    /// Dispatches a remote prompt or JIT approval through [`RemotePendingRegistry`] with a
    /// background long-poll task, strictly enforcing the fallback allowlist on `POST` creation
    /// and zero fallback after `201 Created`.
    #[allow(clippy::too_many_arguments)]
    async fn dispatch_or_attach_remote(
        &self,
        explicit_target_user: Option<&str>,
        requested_id: Option<Uuid>,
        caller_key: &str,
        caller_label: &str,
        scope_fingerprint: [u8; 32],
        kind: RemotePendingKind,
        wire_spec: RemotePromptKindSpec,
        wait_timeout: Duration,
    ) -> BrokerResult<RemoteDispatchOutcome> {
        // 1. Check existing remote pending ticket first (`request_id` or `(caller_key, scope_fingerprint)`).
        match self
            .remote_pending()
            .try_attach(requested_id, caller_key, scope_fingerprint)
        {
            RemoteAttachLookup::Immediate(res) => {
                return Ok(RemoteDispatchOutcome::Remote(res));
            }
            RemoteAttachLookup::ExistingPending {
                local_request_id,
                notified,
            } => {
                if !wait_timeout.is_zero() {
                    let _ = timeout(wait_timeout, notified).await;
                }
                return Ok(RemoteDispatchOutcome::Remote(
                    self.remote_pending().read_after_wait(local_request_id),
                ));
            }
            RemoteAttachLookup::NotFound => {}
        }

        // 2. Resolve target user alias (`target_user` or `default_target_user`).
        let Some((alias, client_cfg)) =
            self.resolve_effective_remote_target(explicit_target_user)?
        else {
            return Ok(RemoteDispatchOutcome::UseLocal {
                fallback_notice: None,
            });
        };

        // 3. For VaultCredential, verify Agent VM target vault is unlocked & writable BEFORE remote POST.
        if let RemotePendingKind::VaultCredential { vault_id, .. } = &kind {
            let _ = self.resolve_agent_writable_vault_for_remote(Some(*vault_id))?;
        }

        let local_request_id = Uuid::new_v4();
        let create_req = RemotePromptCreateRequest {
            protocol_version: REMOTE_PROTOCOL_VERSION,
            client_request_id: Some(local_request_id),
            reported_host: local_reported_host(),
            reported_agent: sanitize_remote_label(caller_label, 64),
            spec: wire_spec,
        };

        let created = match create_remote_prompt(&client_cfg, &create_req).await {
            Ok(resp) => resp,
            Err(err) => {
                if err.is_fallback_eligible() {
                    return Ok(RemoteDispatchOutcome::UseLocal {
                        fallback_notice: Some(format!(
                            "Remote user '{alias}' unavailable ({err}); fell back to local prompt."
                        )),
                    });
                }
                return Err(map_remote_client_error_fail_closed(&alias, err));
            }
        };

        // 4. POST returned 201 Created -> point of no return (ZERO fallback after this point!).
        let deadline = compute_remote_deadline(created.expires_at);
        let (notified, cancel_rx) = self.remote_pending().insert_new(
            local_request_id,
            caller_key.to_owned(),
            scope_fingerprint,
            alias.clone(),
            kind.clone(),
            deadline,
        );

        let weak_broker = self.downgrade_weak();
        let remote_prompt_id = created.remote_prompt_id;
        let retrieval_nonce = created.retrieval_nonce;
        let caller_key_bg = caller_key.to_owned();
        let caller_label_bg = caller_label.to_owned();
        let alias_bg = alias.clone();

        tokio::spawn(async move {
            run_remote_poll_task(
                weak_broker,
                local_request_id,
                alias_bg,
                client_cfg,
                remote_prompt_id,
                retrieval_nonce,
                deadline,
                caller_key_bg,
                caller_label_bg,
                kind,
                cancel_rx,
            )
            .await;
        });

        if !wait_timeout.is_zero() {
            let _ = timeout(wait_timeout, notified).await;
        }

        Ok(RemoteDispatchOutcome::Remote(
            self.remote_pending().read_after_wait(local_request_id),
        ))
    }

    async fn fetch_resolved_secret(
        &self,
        resolved: &ResolvedBrokerEntry,
        secrets_out: &mut Vec<Zeroizing<String>>,
    ) -> BrokerResult<Zeroizing<Vec<u8>>> {
        self.check_totp_allowed_for_field(&resolved.field)?;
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
        target_user: Option<&str>,
        caller_key: &str,
        caller_label: &str,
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
                .all_unlocked_vaults_autonomous(deduped.iter().map(|t| t.vault_id))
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
                            !t.blocked_extra_env
                                && t.raw_executable.as_deref().is_some_and(|raw_exe| {
                                    is_tier2_autonomous_eligible(raw_exe, t.preferred_tier)
                                })
                        });
                    if all_tier2_safe {
                        return Ok(NextAuthOutcome::Authorized { autonomous: true });
                    }
                    // Blocked interpreter, untrusted root, dangerous hook env, script, or entry
                    // `keeper.tier` restriction: fall through to normal RuleStore + JIT Decision Card.
                }
            }
        }

        // 1. Evaluate RuleStore (SessionGrants + SavedRules) for all deduplicated targets.
        let unmatched = self.evaluate_unmatched_targets(tier, &deduped, session_token)?;
        if unmatched.is_empty() {
            return Ok(NextAuthOutcome::Authorized { autonomous: false });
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
        let scope_fp_bytes: [u8; 32] = Sha256::digest(fingerprint.as_bytes()).into();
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

        // 3. Attempt remote JIT approval BEFORE checking `is_headless_mode()`!
        let primary_target = approval_targets.first();
        let mut all_origins = Vec::new();
        for t in &approval_targets {
            for o in &t.origins {
                if !all_origins.contains(o) {
                    all_origins.push(o.clone());
                }
            }
        }
        let preview_rule = SavedRule {
            id: Uuid::nil(),
            vault_uuid: primary_target.map(|t| t.vault_id).unwrap_or_else(Uuid::nil),
            entry_uuid: primary_target.map(|t| t.entry_id).unwrap_or_else(Uuid::nil),
            entry_title: primary_target
                .map(|t| t.entry_title.clone())
                .unwrap_or_default(),
            tier,
            origins: all_origins.clone(),
            executable_name: primary_target.and_then(|t| t.executable_name.clone()),
            consumer_id: primary_target.and_then(|t| t.consumer_id.clone()),
            created_at: 0,
            enabled: true,
        };
        let wire_spec = RemotePromptKindSpec::JitApproval {
            tier: rule_tier_wire_code(tier).to_owned(),
            tier_group: rule_tier_wire_group(tier).to_owned(),
            tier_label: tier.plain_english_label().to_owned(),
            summary: summary.clone(),
            rule_preview: preview_rule.summary(),
            origins: all_origins,
            executable_name: primary_target.and_then(|t| t.executable_name.clone()),
            consumer_id: primary_target.and_then(|t| t.consumer_id.clone()),
        };

        let fallback_notice = match self
            .dispatch_or_attach_remote(
                target_user,
                request_id,
                caller_key,
                caller_label,
                scope_fp_bytes,
                RemotePendingKind::JitApproval {
                    tier,
                    targets: approval_targets.clone(),
                    session_token: session_token.map(str::to_owned),
                    summary: summary.clone(),
                },
                wire_spec,
                wait_dur,
            )
            .await?
        {
            RemoteDispatchOutcome::Remote(res) => match res {
                RemotePendingWaitResult::Approved { .. } => {
                    self.check_not_paused()?;
                    return Ok(NextAuthOutcome::Authorized { autonomous: false });
                }
                RemotePendingWaitResult::AlreadyDelivered => {
                    self.check_not_paused()?;
                    let still_unmatched =
                        self.evaluate_unmatched_targets(tier, &deduped, session_token)?;
                    if still_unmatched.is_empty() {
                        return Ok(NextAuthOutcome::Authorized { autonomous: false });
                    }
                    return Err(proto_err(
                        ErrorCode::Expired,
                        "The one-time approval was already consumed.",
                    )
                    .into());
                }
                RemotePendingWaitResult::ScopeMismatch => {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "request_id does not match the requested authorization scope.",
                    )
                    .into());
                }
                RemotePendingWaitResult::Denied { reason } => {
                    return Err(proto_err(ErrorCode::Declined, reason).into());
                }
                RemotePendingWaitResult::Expired => {
                    return Err(
                        proto_err(ErrorCode::Expired, "The approval request expired.").into(),
                    );
                }
                RemotePendingWaitResult::Failed(code, msg) => {
                    return Err(proto_err(code, msg).into());
                }
                RemotePendingWaitResult::Pending {
                    request_id,
                    routed_to,
                    remaining_sec,
                } => {
                    return Ok(NextAuthOutcome::Pending(json!({
                        "status": "pending_approval",
                        "request_id": request_id.hyphenated().to_string(),
                        "routed_to": routed_to,
                        "tier": tier,
                        "summary": summary,
                        "expires_in_secs": remaining_sec,
                    })));
                }
            },
            RemoteDispatchOutcome::UseLocal { fallback_notice } => fallback_notice,
        };

        if self.is_headless_mode() {
            let detail = match fallback_notice {
                Some(notice) => {
                    format!("{notice} Interactive approval is unavailable in headless mode.")
                }
                None => "Interactive approval is unavailable in headless mode".to_owned(),
            };
            return Err(proto_err(ErrorCode::Declined, detail).into());
        }

        match self
            .next_approvals()
            .submit_or_wait(
                request_id,
                fingerprint,
                tier,
                approval_targets,
                summary,
                wait_dur,
                || self.notify_state_changed(),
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
            } => {
                let mut payload = json!({
                    "status": "pending_approval",
                    "request_id": request_id.hyphenated().to_string(),
                    "tier": tier,
                    "summary": summary,
                    "expires_in_secs": expires_in_secs,
                });
                if let Some(notice) = fallback_notice {
                    if let Some(map) = payload.as_object_mut() {
                        map.insert("fallback_notice".to_owned(), Value::String(notice));
                    }
                }
                Ok(NextAuthOutcome::Pending(payload))
            }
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

        let _ = self
            .refresh_unlocked_vaults_by_filter(vault_filter, false, true)
            .await;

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
        self.refresh_vaults_for_uris(&[raw_uri]).await;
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
                "target_user",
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
        let target_user = opt_string_field(obj, "target_user")?;

        let headers = parse_string_map(obj.get("headers"))?;
        let json_body = obj.get("json").cloned();
        let raw_body = opt_string_field(obj, "body")?.map(ToOwned::to_owned);

        // Derive canonical target origin from URL first (pre-flight before touching any store).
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

        let parsed_tier1 = Tier1SecretUri::parse(raw_uri.trim())
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;

        if let Tier1SecretUri::Ephemeral(eph_uri) = parsed_tier1 {
            let target_origin = validate_prompt_origin(&target_origin_raw).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Unsafe or unsupported target origin: {e}"),
                )
            })?;
            if auth_mode == "basic" {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "Basic auth is not supported for kp-eph:// ephemeral secrets (use bearer or template).",
                )
                .into());
            }
            if auth_mode == "none" {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "Auth mode 'none' is not supported for kp-eph:// ephemeral secrets (use bearer or template).",
                )
                .into());
            }
            if !matches!(auth_mode.as_str(), "bearer" | "template") {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!(
                        "Unsupported auth mode '{auth_mode}' for kp-eph:// ephemeral secrets (expected bearer or template)."
                    ),
                )
                .into());
            }
            let approved_origin =
                ApprovedOrigin::parse(&target_origin, Vec::new(), None, cert_sha256.clone())?;
            self.check_not_paused()?;

            let caller_key = derive_owner_prompt_caller_key(ctx, obj);
            let consumed = self
                .ephemeral_store()
                .take_for_origin(&caller_key, eph_uri.id(), &target_origin, None)
                .map_err(EphemeralError::into_protocol_error)?;

            let secret_str =
                Zeroizing::new(String::from_utf8(consumed.secret.to_vec()).map_err(|_| {
                    proto_err(
                        ErrorCode::InvalidRequest,
                        "Ephemeral HTTP secret must be valid UTF-8.",
                    )
                })?);
            if !secret_str.is_empty() {
                secrets_out.push(secret_str.clone());
            }
            let eph_label = eph_uri.to_uri_string();
            let eph_id_str = eph_uri.id().hyphenated().to_string();

            let event_id = {
                let state = self.lock_state();
                let id = state.activity.begin(BeginActivity {
                    uid: ctx.caller.uid,
                    os_sid: ctx.caller.os_sid.as_deref(),
                    context: attribution,
                    action: "next_http_request",
                    destination: Some(&target_origin),
                    entry: Some(&eph_id_str),
                    vault: Some("ephemeral"),
                    vault_id: None,
                    entry_title: Some("Ephemeral secret"),
                    ..Default::default()
                })?;
                let _ = state.activity.authorize(id, "Owner ephemeral prompt");
                id
            };

            let auth = match auth_mode.as_str() {
                "bearer" => NextHttpAuth::Bearer {
                    secret: secret_str,
                    label: eph_label,
                },
                "template" => NextHttpAuth::Template {
                    secret: secret_str,
                    username: None,
                    label: eph_label,
                },
                _ => unreachable!(),
            };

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
                            detail: Some("Tier 1 ephemeral http_request failed"),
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
                        Some(&eph_id_str),
                        Some("ephemeral"),
                        None,
                        Some("Ephemeral secret"),
                        &format!(
                            "Redacted {} secret match(es) from Tier 1 ephemeral http_request response",
                            resp.redacted_matches
                        ),
                    );
                }
            }

            return Ok(serde_json::to_value(resp)
                .map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?);
        }

        let target_origin = validate_policy_origin(&target_origin_raw).map_err(|e| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Unsafe or unsupported target origin: {e}"),
            )
        })?;

        self.refresh_vaults_for_uris(&[raw_uri]).await;

        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;
        self.check_totp_allowed_for_field(&resolved.field)?;

        if !resolved.policy_hints.allows_origin(&target_origin) {
            return Err(proto_err(
                ErrorCode::Declined,
                format!(
                    "Origin {target_origin} is not permitted by entry's keeper.origins policy."
                ),
            )
            .into());
        }

        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);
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
                    blocked_extra_env: false,
                    preferred_tier: resolved.policy_hints.tier,
                    consumer_id: None,
                    scope_qualifier: None,
                }],
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
                target_user,
                &caller_key,
                &caller_label,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state, workspace unlock/deny status, and keeper.origins.
        self.check_not_paused()?;
        self.refresh_vaults_for_uris_with_cooldown(&[raw_uri], false)
            .await;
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
                "target_user",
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
        let target_user = opt_string_field(obj, "target_user")?;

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

        enum ProxyBindingSource {
            Vault {
                raw_uri: String,
                resolved: Box<ResolvedBrokerEntry>,
            },
            Ephemeral {
                uri: EphemeralSecretUri,
            },
        }

        struct PendingProxyBinding {
            env_var: String,
            source: ProxyBindingSource,
            approved_origins: Vec<ApprovedOrigin>,
            canonical_origins: Vec<String>,
        }

        let proxy_vault_uris: Vec<&str> = secrets_arr
            .iter()
            .filter_map(|item| item.as_object()?.get("uri")?.as_str())
            .filter(|u| !is_ephemeral_uri_prefix(u))
            .collect();
        if !proxy_vault_uris.is_empty() {
            self.refresh_vaults_for_uris(&proxy_vault_uris).await;
        }

        let mut bindings = Vec::with_capacity(secrets_arr.len());
        let mut all_origins = BTreeSet::new();
        let mut seen_eph_ids = BTreeSet::new();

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
            let item_origins = match item_obj.get("origins") {
                Some(v) => parse_string_array(Some(v), "origins")?,
                None => Vec::new(),
            };

            let parsed_tier1 = Tier1SecretUri::parse(raw_uri.trim())
                .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;

            match parsed_tier1 {
                Tier1SecretUri::Ephemeral(eph_uri) => {
                    if !seen_eph_ids.insert(eph_uri.id()) {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            format!(
                                "Duplicate ephemeral secret URI '{}' in single proxy_run request.",
                                eph_uri.to_uri_string()
                            ),
                        )
                        .into());
                    }
                    let raw_origins: Vec<String> = if !item_origins.is_empty() {
                        item_origins
                    } else if !global_origins.is_empty() {
                        global_origins.clone()
                    } else {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            format!(
                                "No approved origins provided for ephemeral secret '{}'.",
                                eph_uri.to_uri_string()
                            ),
                        )
                        .into());
                    };
                    let mut approved = Vec::with_capacity(raw_origins.len());
                    let mut canonical = Vec::with_capacity(raw_origins.len());
                    for o in &raw_origins {
                        let norm = validate_prompt_origin(o).map_err(|e| {
                            proto_err(
                                ErrorCode::InvalidRequest,
                                format!("Invalid origin '{o}': {e}"),
                            )
                        })?;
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
                        source: ProxyBindingSource::Ephemeral { uri: eph_uri },
                        approved_origins: approved,
                        canonical_origins: canonical,
                    });
                }
                Tier1SecretUri::Vault(_) => {
                    let resolved = self
                        .resolve_uri_in_workspace(raw_uri)
                        .map_err(ResolveUriError::into_protocol)?;
                    self.check_totp_allowed_for_field(&resolved.field)?;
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
                                format!(
                                    "Origin {norm} is not permitted by entry's keeper.origins policy."
                                ),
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
                        source: ProxyBindingSource::Vault {
                            raw_uri: raw_uri.to_owned(),
                            resolved: Box::new(resolved),
                        },
                        approved_origins: approved,
                        canonical_origins: canonical,
                    });
                }
            }
        }

        // Authorize ALL vault bindings atomically under ONE composite JIT ticket BEFORE touching
        // EphemeralSecretStore!
        let exe_name = keeper_policy::normalize_executable_name(&command[0]);
        let auth_targets: Vec<AuthTargetSpec> = bindings
            .iter()
            .filter_map(|b| match &b.source {
                ProxyBindingSource::Vault { resolved, .. } => Some(AuthTargetSpec {
                    vault_id: resolved.vault_id,
                    entry_id: resolved.entry_id,
                    entry_title: resolved.title.clone(),
                    origins: b.canonical_origins.clone(),
                    executable_name: exe_name.clone(),
                    raw_executable: Some(command[0].clone()),
                    blocked_extra_env: false,
                    preferred_tier: resolved.policy_hints.tier,
                    consumer_id: None,
                    scope_qualifier: None,
                }),
                ProxyBindingSource::Ephemeral { .. } => None,
            })
            .collect();

        let autonomous = if !auth_targets.is_empty() {
            let distinct_titles: Vec<String> = bindings
                .iter()
                .filter_map(|b| match &b.source {
                    ProxyBindingSource::Vault { resolved, .. } => Some(resolved.title.clone()),
                    ProxyBindingSource::Ephemeral { .. } => None,
                })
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
            let caller_key = derive_owner_prompt_caller_key(ctx, obj);
            let caller_label = derive_owner_prompt_caller_label(attribution);
            let auto = match self
                .authorize_next_actions(
                    RuleTier::Tier1Proxy,
                    auth_targets,
                    session_token,
                    request_id,
                    wait_timeout_sec,
                    summary,
                    target_user,
                    &caller_key,
                    &caller_label,
                )
                .await?
            {
                NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
                NextAuthOutcome::Authorized { autonomous } => autonomous,
            };

            // Post-wait re-validation: re-check pause state, workspace unlock/deny status, and origins.
            self.check_not_paused()?;
            let post_proxy_uris: Vec<&str> = bindings
                .iter()
                .filter_map(|b| match &b.source {
                    ProxyBindingSource::Vault { raw_uri, .. } => Some(raw_uri.as_str()),
                    ProxyBindingSource::Ephemeral { .. } => None,
                })
                .collect();
            self.refresh_vaults_for_uris_with_cooldown(&post_proxy_uris, false)
                .await;
            for b in &mut bindings {
                if let ProxyBindingSource::Vault {
                    ref raw_uri,
                    ref mut resolved,
                } = b.source
                {
                    let refreshed = self
                        .resolve_uri_in_workspace(raw_uri)
                        .map_err(ResolveUriError::into_protocol)?;
                    for norm in &b.canonical_origins {
                        if !refreshed.policy_hints.allows_origin(norm) {
                            return Err(proto_err(
                                ErrorCode::Declined,
                                format!(
                                    "Origin {norm} is not permitted by entry's keeper.origins policy."
                                ),
                            )
                            .into());
                        }
                    }
                    **resolved = refreshed;
                }
            }
            auto
        } else {
            self.check_not_paused()?;
            false
        };

        // Acquire command slot BEFORE burning any ephemeral secrets!
        let _slot = self.try_acquire_command_slot()?;

        // Fetch all vault secrets BEFORE touching EphemeralSecretStore so vault errors never burn
        // ephemeral secrets.
        let mut vault_secrets: HashMap<usize, Zeroizing<String>> = HashMap::new();
        for (idx, b) in bindings.iter().enumerate() {
            if let ProxyBindingSource::Vault { resolved, .. } = &b.source {
                let secret_bytes = self.fetch_resolved_secret(resolved, secrets_out).await?;
                let secret_str =
                    Zeroizing::new(String::from_utf8(secret_bytes.to_vec()).map_err(|_| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            "Proxy secret value must be valid UTF-8.",
                        )
                    })?);
                vault_secrets.insert(idx, secret_str);
            }
        }

        // Atomically validate and burn ALL ephemeral bindings in a single take_batch call!
        let mut eph_indices: Vec<usize> = Vec::new();
        let mut eph_batch_items: Vec<(Uuid, &[String])> = Vec::new();
        for (idx, b) in bindings.iter().enumerate() {
            if let ProxyBindingSource::Ephemeral { uri } = &b.source {
                eph_indices.push(idx);
                eph_batch_items.push((uri.id(), b.canonical_origins.as_slice()));
            }
        }
        let mut eph_secrets: HashMap<usize, Zeroizing<String>> = HashMap::new();
        if !eph_batch_items.is_empty() {
            let caller_key = derive_owner_prompt_caller_key(ctx, obj);
            let consumed_batch = self
                .ephemeral_store()
                .take_batch(&caller_key, &eph_batch_items, None)
                .map_err(EphemeralError::into_protocol_error)?;
            for (idx, consumed) in eph_indices.into_iter().zip(consumed_batch) {
                let secret_str =
                    Zeroizing::new(String::from_utf8(consumed.secret.to_vec()).map_err(|_| {
                        proto_err(
                            ErrorCode::InvalidRequest,
                            "Ephemeral proxy secret value must be valid UTF-8.",
                        )
                    })?);
                if !secret_str.is_empty() {
                    secrets_out.push(secret_str.clone());
                }
                eph_secrets.insert(idx, secret_str);
            }
        }

        let (primary_entry_id, primary_vault_name, primary_vault_id, primary_title) =
            match &bindings[0].source {
                ProxyBindingSource::Vault { resolved, .. } => (
                    resolved.entry_id.hyphenated().to_string(),
                    resolved.vault_name.clone(),
                    Some(resolved.vault_id.hyphenated().to_string()),
                    resolved.title.clone(),
                ),
                ProxyBindingSource::Ephemeral { uri } => (
                    uri.id().hyphenated().to_string(),
                    "ephemeral".to_owned(),
                    None,
                    "Ephemeral secret".to_owned(),
                ),
            };
        let origins_joined = all_origins.into_iter().collect::<Vec<_>>().join(", ");
        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_proxy_run",
                destination: Some(&origins_joined),
                entry: Some(&primary_entry_id),
                vault: Some(&primary_vault_name),
                vault_id: primary_vault_id.as_deref(),
                entry_title: Some(&primary_title),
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
        for (idx, b) in bindings.iter().enumerate() {
            match &b.source {
                ProxyBindingSource::Vault { resolved, .. } => {
                    let secret_str = vault_secrets
                        .remove(&idx)
                        .expect("vault secret fetched above");
                    mappings.push(ProxySecretMapping {
                        env_var: b.env_var.clone(),
                        label: resolved.uri.clone(),
                        secret: secret_str,
                        username: (!resolved.username.is_empty())
                            .then(|| resolved.username.clone()),
                        approved_origins: b.approved_origins.clone(),
                    });
                }
                ProxyBindingSource::Ephemeral { uri } => {
                    let secret_str = eph_secrets
                        .remove(&idx)
                        .expect("ephemeral secret consumed above");
                    mappings.push(ProxySecretMapping {
                        env_var: b.env_var.clone(),
                        label: uri.to_uri_string(),
                        secret: secret_str,
                        username: None,
                        approved_origins: b.approved_origins.clone(),
                    });
                }
            }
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
                    Some(&primary_entry_id),
                    Some(&primary_vault_name),
                    primary_vault_id.as_deref(),
                    Some(&primary_title),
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
                    Some(&primary_entry_id),
                    Some(&primary_vault_name),
                    primary_vault_id.as_deref(),
                    Some(&primary_title),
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
                "target_user",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let mut command = parse_string_array(obj.get("command"), "command")?;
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
        let target_user = opt_string_field(obj, "target_user")?;

        let env_specs = parse_var_uri_list(obj.get("env"), "env")?;
        let file_specs = parse_file_uri_list(obj.get("files"))?;
        let stdin_uri = opt_string_field(obj, "stdin_uri")?.map(ToOwned::to_owned);

        // HARD BLOCK: kp-eph:// ephemeral secrets are strictly prohibited in Tier 2 run_command!
        if env_specs.iter().any(|(_, u)| is_ephemeral_uri_prefix(u))
            || file_specs
                .iter()
                .any(|(_, _, u)| is_ephemeral_uri_prefix(u))
            || stdin_uri.as_deref().is_some_and(is_ephemeral_uri_prefix)
        {
            return Err(proto_err(
                ErrorCode::Declined,
                "Ephemeral secrets (kp-eph://) are strictly prohibited in Tier 2 run_command.",
            )
            .into());
        }

        let file_vars: Vec<String> = file_specs.iter().map(|(v, _, _)| v.clone()).collect();
        // Fast-fail exfil guardrail before approval or secret fetch!
        check_exfil_guardrail(&command, &file_vars, &[])?;

        let mut all_run_uris: Vec<&str> = Vec::with_capacity(
            env_specs.len() + file_specs.len() + usize::from(stdin_uri.is_some()),
        );
        for (_, u) in &env_specs {
            all_run_uris.push(u.as_str());
        }
        for (_, _, u) in &file_specs {
            all_run_uris.push(u.as_str());
        }
        if let Some(ref u) = stdin_uri {
            all_run_uris.push(u.as_str());
        }
        self.refresh_vaults_for_uris(&all_run_uris).await;

        let mut resolved_env = Vec::with_capacity(env_specs.len());
        for (var, uri) in env_specs {
            validate_env_var_name(&var)?;
            let r = self
                .resolve_uri_in_workspace(&uri)
                .map_err(ResolveUriError::into_protocol)?;
            self.check_totp_allowed_for_field(&r.field)?;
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
            self.check_totp_allowed_for_field(&r.field)?;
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
                self.check_totp_allowed_for_field(&r.field)?;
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
        let blocked_extra_env = has_blocked_tier2_autonomous_env(&extra_env)
            || resolved_env
                .iter()
                .any(|(var, _, _)| is_blocked_tier2_autonomous_env_key(var))
            || resolved_files
                .iter()
                .any(|(var, _, _, _)| is_blocked_tier2_autonomous_env_key(var));
        for (_, _, r) in &resolved_env {
            distinct_titles.insert(r.title.clone());
            auth_targets.push(AuthTargetSpec {
                vault_id: r.vault_id,
                entry_id: r.entry_id,
                entry_title: r.title.clone(),
                origins: Vec::new(),
                executable_name: exe_name.clone(),
                raw_executable: Some(command[0].clone()),
                blocked_extra_env,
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
                blocked_extra_env,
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
                blocked_extra_env,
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

        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);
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
                target_user,
                &caller_key,
                &caller_label,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state and re-resolve every workspace URI.
        self.check_not_paused()?;
        let mut post_run_uris: Vec<&str> = Vec::with_capacity(
            resolved_env.len() + resolved_files.len() + usize::from(resolved_stdin.is_some()),
        );
        for (_, u, _) in &resolved_env {
            post_run_uris.push(u.as_str());
        }
        for (_, _, u, _) in &resolved_files {
            post_run_uris.push(u.as_str());
        }
        if let Some((ref u, _)) = resolved_stdin {
            post_run_uris.push(u.as_str());
        }
        self.refresh_vaults_for_uris_with_cooldown(&post_run_uris, false)
            .await;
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

        // Anti-TOCTOU post-auth re-validation for autonomous Tier 2 execution: verify that
        // every re-resolved vault is STILL unlocked + autonomous_sandbox, every entry's
        // `keeper.tier` still permits Tier 2, and pin `command[0]` to the verified canonical
        // executable path so PATH cannot shift between check and spawn.
        if autonomous {
            let all_still_autonomous = {
                let state = self.lock_state();
                let all_vids = resolved_env
                    .iter()
                    .map(|(_, _, r)| r.vault_id)
                    .chain(resolved_files.iter().map(|(_, _, _, r)| r.vault_id))
                    .chain(resolved_stdin.iter().map(|(_, r)| r.vault_id));
                state.workspace.all_unlocked_vaults_autonomous(all_vids)
            };
            let all_tiers_still_allowed = resolved_env
                .iter()
                .map(|(_, _, r)| r.policy_hints.tier)
                .chain(
                    resolved_files
                        .iter()
                        .map(|(_, _, _, r)| r.policy_hints.tier),
                )
                .chain(resolved_stdin.iter().map(|(_, r)| r.policy_hints.tier))
                .all(|tier| matches!(tier, None | Some(PreferredTier::Run)));
            let verified_exe = resolve_tier2_autonomous_executable(&command[0]);
            if !all_still_autonomous
                || !all_tiers_still_allowed
                || blocked_extra_env
                || verified_exe.is_none()
            {
                return Err(proto_err(
                    ErrorCode::Declined,
                    "Autonomous Tier 2 authorization is no longer valid; failing closed.",
                )
                .into());
            }
            if let Some(canon_exe) = verified_exe {
                command[0] = canon_exe;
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
                "field",
                "ttl_secs",
                "request_id",
                "wait_timeout_sec",
                "session_token",
                "target_user",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;

        let raw_uri = req_nonempty_str(obj, "uri")?;
        let consumer_id = req_nonempty_str(obj, "consumer_id")?;
        let raw_origin = req_nonempty_str(obj, "origin")?;
        let requested_field_raw = opt_string_field(obj, "field")?;
        let ttl_secs = opt_i64_field(obj, "ttl_secs")?
            .map(|v| v.clamp(1, MAX_SECRET_REF_TTL_SECS as i64) as u64)
            .unwrap_or(DEFAULT_SECRET_REF_TTL_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, MAX_WAIT_TIMEOUT_SECS as i64) as u64)
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_SECS);
        let session_token = opt_string_field(obj, "session_token")?;
        let target_user = opt_string_field(obj, "target_user")?;

        let consumer_scope = self.registered_consumer_scope(consumer_id).ok_or_else(|| {
            proto_err(
                ErrorCode::InvalidRequest,
                format!("Consumer '{consumer_id}' is not registered or has been revoked."),
            )
        })?;

        let parsed_tier1 = Tier1SecretUri::parse(raw_uri.trim())
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;

        if let Tier1SecretUri::Ephemeral(eph_uri) = parsed_tier1 {
            let normalized_origin = validate_prompt_origin(raw_origin).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid origin '{raw_origin}': {e}"),
                )
            })?;
            let explicit_field = match requested_field_raw {
                None => None,
                Some("password") => Some(SecretField::Password),
                Some("totp") => Some(SecretField::Totp),
                Some(other) => {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        format!(
                            "Invalid field '{other}' for kp-eph:// mint_secret_ref (expected 'password' or 'totp')."
                        ),
                    )
                    .into());
                }
            };

            let caller_key = derive_owner_prompt_caller_key(ctx, obj);
            let state = self.lock_state();
            if state.workspace.paused {
                return Err(proto_err(ErrorCode::Paused, "Agent access is paused.").into());
            }
            if self.registered_consumer_scope(consumer_id).is_none() {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Consumer '{consumer_id}' is not registered or has been revoked."),
                )
                .into());
            }

            let consumed = self
                .ephemeral_store()
                .take_for_origin(
                    &caller_key,
                    eph_uri.id(),
                    &normalized_origin,
                    Some(consumer_id),
                )
                .map_err(EphemeralError::into_protocol_error)?;
            let target_field =
                explicit_field.unwrap_or_else(|| consumed.kind.default_secret_field());
            let eph_id_str = eph_uri.id().hyphenated().to_string();
            let nil_vault_str = Uuid::nil().hyphenated().to_string();

            let event_id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: "next_mint_secret_ref",
                destination: Some(&normalized_origin),
                entry: Some(&eph_id_str),
                vault: Some("ephemeral"),
                vault_id: Some(&nil_vault_str),
                entry_title: Some("Ephemeral secret"),
                ..Default::default()
            })?;
            let minted = match self.secret_refs().mint_ephemeral(
                consumer_id,
                &normalized_origin,
                eph_uri.id(),
                consumed.kind,
                target_field,
                consumed.secret,
                ttl_secs,
                consumed.expires_at,
            ) {
                Ok(m) => m,
                Err(e) => {
                    let _ = state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: "Failed",
                            detail: Some(&format!(
                                "Failed minting ephemeral secretRef for consumer '{consumer_id}'"
                            )),
                            ..Default::default()
                        },
                    );
                    return Err(match e {
                        crate::secret_ref::SecretRefError::Expired => {
                            proto_err(ErrorCode::Expired, e.to_string()).into()
                        }
                        other => proto_err(ErrorCode::InvalidRequest, other.to_string()).into(),
                    });
                }
            };
            let _ = state.activity.authorize(event_id, "Owner ephemeral prompt");
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    detail: Some(&format!(
                        "Minted single-use ephemeral secretRef for consumer '{consumer_id}'"
                    )),
                    ..Default::default()
                },
            );

            return Ok(serde_json::to_value(minted)
                .map_err(|_| proto_err(ErrorCode::InvalidResponse, ""))?);
        }

        if requested_field_raw.is_some() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "Use #<field> fragment on kp:// URIs; 'field' parameter is only for kp-eph:// URIs.",
            )
            .into());
        }

        self.refresh_vaults_for_uris(&[raw_uri]).await;

        let resolved = self
            .resolve_uri_in_workspace(raw_uri)
            .map_err(ResolveUriError::into_protocol)?;
        self.check_totp_allowed_for_field(&resolved.field)?;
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

        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);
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
                    blocked_extra_env: false,
                    preferred_tier: resolved.policy_hints.tier,
                    consumer_id: Some(consumer_id.to_owned()),
                    scope_qualifier: Some(consumer_id.to_owned()),
                }],
                session_token,
                request_id,
                wait_timeout_sec,
                summary,
                target_user,
                &caller_key,
                &caller_label,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation: re-check pause state, registered consumer + scope, workspace
        // unlock/deny/autonomous status, and origins before fetching secret bytes.
        self.refresh_vaults_for_uris_with_cooldown(&[raw_uri], false)
            .await;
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
        let target_user = opt_string_field(obj, "target_user")?;

        enum NextSshOp {
            Exec {
                command: String,
                sudo: bool,
                sudo_entry: Option<Uuid>,
                username: Option<String>,
                password_uri: Option<Box<Tier1SecretUri>>,
                sudo_secret_uri: Option<Box<Tier1SecretUri>>,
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

        let (vault_entry, ssh_op) = match op {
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
                        "username",
                        "password_uri",
                        "sudo_secret_uri",
                        "attachment",
                        "host_key_sha256",
                        "timeout",
                        "reuse_minutes",
                        "request_id",
                        "wait_timeout_sec",
                        "session_token",
                        "target_user",
                        "context",
                        "token",
                    ],
                )?;
                let vault_opt = opt_uuid_field(obj, "vault")?;
                let entry_opt = opt_uuid_field(obj, "entry")?;
                let vault_entry = match (vault_opt, entry_opt) {
                    (Some(v), Some(e)) => Some((v, e)),
                    (None, None) => None,
                    _ => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "Provide both 'vault' and 'entry' together, or omit both when using username + password_uri.",
                        )
                        .into());
                    }
                };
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
                let username = opt_string_field(obj, "username")?.map(str::to_owned);
                let password_uri = match opt_string_field(obj, "password_uri")? {
                    Some(raw) => Some(Box::new(
                        Tier1SecretUri::parse(raw.trim())
                            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?,
                    )),
                    None => None,
                };
                let sudo_secret_uri = match opt_string_field(obj, "sudo_secret_uri")? {
                    Some(raw) => Some(Box::new(
                        Tier1SecretUri::parse(raw.trim())
                            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?,
                    )),
                    None => None,
                };

                if sudo_entry.is_some() && !sudo {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "sudo_entry requires sudo: true.",
                    )
                    .into());
                }
                if sudo_secret_uri.is_some() && !sudo {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "sudo_secret_uri requires sudo: true.",
                    )
                    .into());
                }
                if sudo_entry.is_some() && sudo_secret_uri.is_some() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "Provide either sudo_entry or sudo_secret_uri, not both.",
                    )
                    .into());
                }
                if sudo_entry.is_some() && vault_entry.is_none() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "sudo_entry requires vault and entry.",
                    )
                    .into());
                }
                if vault_entry.is_none() {
                    if password_uri.is_none() || username.is_none() {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "next_ssh_exec requires either (vault, entry) or (username, password_uri).",
                        )
                        .into());
                    }
                    if attachment_name.is_some() {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "attachment requires vault and entry.",
                        )
                        .into());
                    }
                }
                let uses_ephemeral = password_uri
                    .as_deref()
                    .is_some_and(Tier1SecretUri::is_ephemeral)
                    || sudo_secret_uri
                        .as_deref()
                        .is_some_and(Tier1SecretUri::is_ephemeral);
                if uses_ephemeral && vault_entry.is_none() && requested_host_key.is_none() {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "host_key_sha256 is required when using kp-eph:// without a vault entry.",
                    )
                    .into());
                }
                if let (
                    Some(Tier1SecretUri::Ephemeral(p_eph)),
                    Some(Tier1SecretUri::Ephemeral(s_eph)),
                ) = (password_uri.as_deref(), sudo_secret_uri.as_deref())
                {
                    if p_eph.id() == s_eph.id() {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "password_uri and sudo_secret_uri cannot reference the same single-use kp-eph:// URI.",
                        )
                        .into());
                    }
                }

                (
                    vault_entry,
                    NextSshOp::Exec {
                        command,
                        sudo,
                        sudo_entry,
                        username,
                        password_uri,
                        sudo_secret_uri,
                    },
                )
            }
            "next_ssh_upload" => {
                if obj.contains_key("password_uri") || obj.contains_key("sudo_secret_uri") {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "password_uri and sudo_secret_uri are only supported on next_ssh_exec (not ssh_transfer).",
                    )
                    .into());
                }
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
                        "target_user",
                        "context",
                        "token",
                    ],
                )?;
                let vault_id = req_uuid_field(obj, "vault")?;
                let entry_id = req_uuid_field(obj, "entry")?;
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
                (
                    Some((vault_id, entry_id)),
                    NextSshOp::Upload {
                        remote_path,
                        mode,
                        upload_bytes,
                    },
                )
            }
            "next_ssh_download" => {
                if obj.contains_key("password_uri") || obj.contains_key("sudo_secret_uri") {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "password_uri and sudo_secret_uri are only supported on next_ssh_exec (not ssh_transfer).",
                    )
                    .into());
                }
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
                        "target_user",
                        "context",
                        "token",
                    ],
                )?;
                let vault_id = req_uuid_field(obj, "vault")?;
                let entry_id = req_uuid_field(obj, "entry")?;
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
                (
                    Some((vault_id, entry_id)),
                    NextSshOp::Download {
                        remote_path,
                        encoding_base64,
                        max_bytes,
                    },
                )
            }
            _ => unreachable!(),
        };

        // Refresh all vaults referenced by (vault, entry) or kp:// URI fields BEFORE auth.
        if let Some((vid, _)) = vault_entry {
            let _ = self.check_and_reload_vault(vid, false, true).await;
        }
        let mut vault_uri_strings: Vec<String> = Vec::new();
        if let NextSshOp::Exec {
            password_uri,
            sudo_secret_uri,
            ..
        } = &ssh_op
        {
            if let Some(Tier1SecretUri::Vault(u)) = password_uri.as_deref() {
                vault_uri_strings.push(u.to_uri_string());
            }
            if let Some(Tier1SecretUri::Vault(u)) = sudo_secret_uri.as_deref() {
                vault_uri_strings.push(u.to_uri_string());
            }
        }
        if !vault_uri_strings.is_empty() {
            let refs: Vec<&str> = vault_uri_strings.iter().map(String::as_str).collect();
            self.refresh_vaults_for_uris(&refs).await;
        }

        // Resolve & enforce keeper.origins on ALL kp:// / vault targets BEFORE touching
        // EphemeralSecretStore!
        let mut auth_targets: Vec<AuthTargetSpec> = Vec::new();
        let mut primary_resolved: Option<ResolvedBrokerEntry> = None;

        if let Some((vault_id, entry_id)) = vault_entry {
            let entry_uri =
                SecretUri::id(vault_id, entry_id, SecretField::Password).to_uri_string();
            let resolved = self
                .resolve_uri_in_workspace(&entry_uri)
                .map_err(ResolveUriError::into_protocol)?;
            if !resolved.policy_hints.allows_origin(&origin_url) {
                return Err(proto_err(
                    ErrorCode::Declined,
                    format!(
                        "Origin {origin_url} is not permitted by entry's keeper.origins policy."
                    ),
                )
                .into());
            }
            auth_targets.push(AuthTargetSpec {
                vault_id: resolved.vault_id,
                entry_id: resolved.entry_id,
                entry_title: resolved.title.clone(),
                origins: vec![origin_url.clone()],
                executable_name: None,
                raw_executable: None,
                blocked_extra_env: false,
                preferred_tier: resolved.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
            primary_resolved = Some(resolved);
        }

        let sudo_entry_id = match &ssh_op {
            NextSshOp::Exec { sudo_entry, .. } => *sudo_entry,
            _ => None,
        };
        if let (Some((vault_id, _)), Some(seid)) = (vault_entry, sudo_entry_id) {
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
                blocked_extra_env: false,
                preferred_tier: sudo_resolved.policy_hints.tier,
                consumer_id: None,
                scope_qualifier: None,
            });
        }

        let mut resolved_pw_uri: Option<ResolvedBrokerEntry> = None;
        let mut resolved_sudo_uri: Option<ResolvedBrokerEntry> = None;
        if let NextSshOp::Exec {
            password_uri,
            sudo_secret_uri,
            ..
        } = &ssh_op
        {
            if let Some(Tier1SecretUri::Vault(u)) = password_uri.as_deref() {
                let r = self
                    .resolve_uri_in_workspace(&u.to_uri_string())
                    .map_err(ResolveUriError::into_protocol)?;
                self.check_totp_allowed_for_field(&r.field)?;
                if !r.policy_hints.allows_origin(&origin_url) {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!(
                            "Origin {origin_url} is not permitted by password_uri's keeper.origins policy."
                        ),
                    )
                    .into());
                }
                auth_targets.push(AuthTargetSpec {
                    vault_id: r.vault_id,
                    entry_id: r.entry_id,
                    entry_title: r.title.clone(),
                    origins: vec![origin_url.clone()],
                    executable_name: None,
                    raw_executable: None,
                    blocked_extra_env: false,
                    preferred_tier: r.policy_hints.tier,
                    consumer_id: None,
                    scope_qualifier: None,
                });
                resolved_pw_uri = Some(r);
            }
            if let Some(Tier1SecretUri::Vault(u)) = sudo_secret_uri.as_deref() {
                let r = self
                    .resolve_uri_in_workspace(&u.to_uri_string())
                    .map_err(ResolveUriError::into_protocol)?;
                self.check_totp_allowed_for_field(&r.field)?;
                if !r.policy_hints.allows_origin(&origin_url) {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!(
                            "Origin {origin_url} is not permitted by sudo_secret_uri's keeper.origins policy."
                        ),
                    )
                    .into());
                }
                auth_targets.push(AuthTargetSpec {
                    vault_id: r.vault_id,
                    entry_id: r.entry_id,
                    entry_title: r.title.clone(),
                    origins: vec![origin_url.clone()],
                    executable_name: None,
                    raw_executable: None,
                    blocked_extra_env: false,
                    preferred_tier: r.policy_hints.tier,
                    consumer_id: None,
                    scope_qualifier: None,
                });
                resolved_sudo_uri = Some(r);
            }
        }

        let autonomous = if !auth_targets.is_empty() {
            let label_title = primary_resolved
                .as_ref()
                .or(resolved_pw_uri.as_ref())
                .or(resolved_sudo_uri.as_ref())
                .map(|r| r.title.as_str())
                .unwrap_or("SSH credential");
            let summary = match &ssh_op {
                NextSshOp::Exec { sudo, .. } => format!(
                    "Allow SSH/SFTP (secret hidden) {} using '{}' on {}",
                    if *sudo { "sudo exec" } else { "exec" },
                    label_title,
                    origin_url
                ),
                NextSshOp::Upload { remote_path, .. } => format!(
                    "Allow SSH/SFTP (secret hidden) upload to '{}' using '{}' on {}",
                    remote_path, label_title, origin_url
                ),
                NextSshOp::Download { remote_path, .. } => format!(
                    "Allow SSH/SFTP (secret hidden) download from '{}' using '{}' on {}",
                    remote_path, label_title, origin_url
                ),
            };
            let caller_key = derive_owner_prompt_caller_key(ctx, obj);
            let caller_label = derive_owner_prompt_caller_label(attribution);
            let auto = match self
                .authorize_next_actions(
                    RuleTier::Tier1Ssh,
                    auth_targets,
                    session_token,
                    request_id,
                    wait_timeout_sec,
                    summary,
                    target_user,
                    &caller_key,
                    &caller_label,
                )
                .await?
            {
                NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
                NextAuthOutcome::Authorized { autonomous } => autonomous,
            };

            // Post-wait re-validation on all vault targets BEFORE touching EphemeralSecretStore.
            self.check_not_paused()?;
            if let Some((vault_id, entry_id)) = vault_entry {
                let _ = self.check_and_reload_vault(vault_id, false, false).await;
                let entry_uri =
                    SecretUri::id(vault_id, entry_id, SecretField::Password).to_uri_string();
                let resolved = self
                    .resolve_uri_in_workspace(&entry_uri)
                    .map_err(ResolveUriError::into_protocol)?;
                if !resolved.policy_hints.allows_origin(&origin_url) {
                    return Err(proto_err(
                        ErrorCode::Declined,
                        format!(
                            "Origin {origin_url} is not permitted by entry's keeper.origins policy."
                        ),
                    )
                    .into());
                }
                primary_resolved = Some(resolved);
                if let Some(seid) = sudo_entry_id {
                    let sudo_uri =
                        SecretUri::id(vault_id, seid, SecretField::Password).to_uri_string();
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
            }
            if !vault_uri_strings.is_empty() {
                let refs: Vec<&str> = vault_uri_strings.iter().map(String::as_str).collect();
                self.refresh_vaults_for_uris_with_cooldown(&refs, false)
                    .await;
            }
            if let NextSshOp::Exec {
                password_uri,
                sudo_secret_uri,
                ..
            } = &ssh_op
            {
                if let Some(Tier1SecretUri::Vault(u)) = password_uri.as_deref() {
                    let r = self
                        .resolve_uri_in_workspace(&u.to_uri_string())
                        .map_err(ResolveUriError::into_protocol)?;
                    if !r.policy_hints.allows_origin(&origin_url) {
                        return Err(proto_err(
                            ErrorCode::Declined,
                            format!(
                                "Origin {origin_url} is not permitted by password_uri's keeper.origins policy."
                            ),
                        )
                        .into());
                    }
                    resolved_pw_uri = Some(r);
                }
                if let Some(Tier1SecretUri::Vault(u)) = sudo_secret_uri.as_deref() {
                    let r = self
                        .resolve_uri_in_workspace(&u.to_uri_string())
                        .map_err(ResolveUriError::into_protocol)?;
                    if !r.policy_hints.allows_origin(&origin_url) {
                        return Err(proto_err(
                            ErrorCode::Declined,
                            format!(
                                "Origin {origin_url} is not permitted by sudo_secret_uri's keeper.origins policy."
                            ),
                        )
                        .into());
                    }
                    resolved_sudo_uri = Some(r);
                }
            }
            auto
        } else {
            self.check_not_paused()?;
            false
        };

        // Load vault-backed SSH credentials & any kp:// URI secrets BEFORE burning ephemeral secrets!
        let mut secret_material = if let Some((vault_id, entry_id)) = vault_entry {
            self.load_next_ssh_secret_material(
                vault_id,
                entry_id,
                sudo_entry_id,
                attachment_name,
                secrets_out,
            )
            .await?
        } else {
            SecretMaterial {
                username: match &ssh_op {
                    NextSshOp::Exec { username, .. } => username.clone().unwrap_or_default(),
                    _ => String::new(),
                },
                password: Zeroizing::new(String::new()),
                url: origin_url.clone(),
                totp_code: None,
                custom_attributes: BTreeMap::new(),
                ssh_private_key: None,
                ssh_passphrase: None,
                forbidden_variants: Vec::new(),
            }
        };

        if let NextSshOp::Exec {
            username: Some(override_user),
            ..
        } = &ssh_op
        {
            secret_material.username = override_user.clone();
        }
        if let Some(ref r_pw) = resolved_pw_uri {
            let raw = self.fetch_resolved_secret(r_pw, secrets_out).await?;
            let pw = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "SSH password_uri secret must be valid UTF-8.",
                )
            })?);
            if !pw.is_empty() {
                secret_material
                    .forbidden_variants
                    .push(pw.as_str().to_owned());
            }
            secret_material.password = pw;
        }
        if let Some(ref r_sudo) = resolved_sudo_uri {
            let raw = self.fetch_resolved_secret(r_sudo, secrets_out).await?;
            let sudo_pw = Zeroizing::new(String::from_utf8(raw.to_vec()).map_err(|_| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    "SSH sudo_secret_uri secret must be valid UTF-8.",
                )
            })?);
            if !sudo_pw.is_empty() {
                secret_material
                    .forbidden_variants
                    .push(sudo_pw.as_str().to_owned());
            }
            secret_material
                .custom_attributes
                .insert("sudo_password".to_owned(), sudo_pw);
        }

        // Atomically validate and burn any kp-eph:// secrets RIGHT BEFORE dialing SSH!
        let mut primary_eph_id: Option<Uuid> = None;
        if let NextSshOp::Exec {
            password_uri,
            sudo_secret_uri,
            ..
        } = &ssh_op
        {
            let target_origins = [origin_url.clone()];
            let mut eph_roles: Vec<bool> = Vec::new(); // true = password, false = sudo
            let mut eph_batch: Vec<(Uuid, &[String])> = Vec::new();
            if let Some(Tier1SecretUri::Ephemeral(eph)) = password_uri.as_deref() {
                primary_eph_id = Some(eph.id());
                eph_roles.push(true);
                eph_batch.push((eph.id(), &target_origins));
            }
            if let Some(Tier1SecretUri::Ephemeral(eph)) = sudo_secret_uri.as_deref() {
                if primary_eph_id.is_none() {
                    primary_eph_id = Some(eph.id());
                }
                eph_roles.push(false);
                eph_batch.push((eph.id(), &target_origins));
            }
            if !eph_batch.is_empty() {
                let caller_key = derive_owner_prompt_caller_key(ctx, obj);
                let consumed_batch = self
                    .ephemeral_store()
                    .take_batch(&caller_key, &eph_batch, None)
                    .map_err(EphemeralError::into_protocol_error)?;
                for (is_password, consumed) in eph_roles.into_iter().zip(consumed_batch) {
                    let val = Zeroizing::new(String::from_utf8(consumed.secret.to_vec()).map_err(
                        |_| {
                            proto_err(
                                ErrorCode::InvalidRequest,
                                "Ephemeral SSH secret must be valid UTF-8.",
                            )
                        },
                    )?);
                    if !val.is_empty() {
                        secrets_out.push(val.clone());
                        secret_material
                            .forbidden_variants
                            .push(val.as_str().to_owned());
                    }
                    if is_password {
                        secret_material.password = val;
                    } else {
                        secret_material
                            .custom_attributes
                            .insert("sudo_password".to_owned(), val);
                    }
                }
            }
        }

        let (audit_entry_id, audit_vault_name, audit_vault_id, audit_title) =
            if let Some(ref resolved) = primary_resolved {
                (
                    resolved.entry_id.hyphenated().to_string(),
                    resolved.vault_name.clone(),
                    Some(resolved.vault_id.hyphenated().to_string()),
                    resolved.title.clone(),
                )
            } else if let Some(ref resolved) = resolved_pw_uri {
                (
                    resolved.entry_id.hyphenated().to_string(),
                    resolved.vault_name.clone(),
                    Some(resolved.vault_id.hyphenated().to_string()),
                    resolved.title.clone(),
                )
            } else {
                (
                    primary_eph_id
                        .unwrap_or_else(Uuid::nil)
                        .hyphenated()
                        .to_string(),
                    "ephemeral".to_owned(),
                    None,
                    "Ephemeral SSH secret".to_owned(),
                )
            };

        let event_id = {
            let state = self.lock_state();
            let id = state.activity.begin(BeginActivity {
                uid: ctx.caller.uid,
                os_sid: ctx.caller.os_sid.as_deref(),
                context: attribution,
                action: op,
                destination: Some(&origin_url),
                entry: Some(&audit_entry_id),
                vault: Some(&audit_vault_name),
                vault_id: audit_vault_id.as_deref(),
                entry_title: Some(&audit_title),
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
                "target_user",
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
        let target_user = opt_string_field(obj, "target_user")?;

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

        let _ = self
            .check_and_reload_vault(edit_req.vault, false, false)
            .await;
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

        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);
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
                    blocked_extra_env: false,
                    preferred_tier: None,
                    consumer_id: None,
                    scope_qualifier: Some(edit_digest),
                }],
                None,
                request_id,
                wait_timeout_sec,
                summary,
                target_user,
                &caller_key,
                &caller_label,
            )
            .await?
        {
            NextAuthOutcome::Pending(pending_resp) => return Ok(pending_resp),
            NextAuthOutcome::Authorized { autonomous } => autonomous,
        };

        // Post-wait re-validation before mutating vault!
        let _ = self
            .check_and_reload_vault(edit_req.vault, false, false)
            .await;
        let _sync_guard = self.lock_vault_sync(edit_req.vault).await;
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

    async fn handle_next_vault_reload(
        &self,
        obj: &Map<String, Value>,
        attribution: &Attribution,
        caller: &CallerIdentity,
    ) -> BrokerResult<Value> {
        reject_unknown_keys(
            obj,
            &["version", "operation", "vault", "force", "context", "token"],
        )?;
        self.check_not_paused()?;

        let vault_filter = opt_string_field(obj, "vault")?
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let force = opt_bool_field(obj, "force", true)?;

        let matched_vaults: Vec<(Uuid, String, bool)> = {
            let state = self.lock_state();
            state
                .workspace
                .registry
                .registrations()
                .iter()
                .filter(|reg| {
                    vault_filter.is_none_or(|vf| {
                        reg.name.eq_ignore_ascii_case(vf)
                            || reg.id.hyphenated().to_string().eq_ignore_ascii_case(vf)
                    })
                })
                .map(|reg| {
                    let unlocked = state.workspace.owner_session(reg.id).is_some()
                        && self.vault_provider().is_vault_unlocked(reg.id);
                    (reg.id, reg.name.clone(), unlocked)
                })
                .collect()
        };

        if let Some(vf) = vault_filter {
            if matched_vaults.is_empty() {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Vault '{vf}' not found."),
                )
                .into());
            }
        }

        let event_id = {
            let state = self.lock_state();
            state.activity.begin(BeginActivity {
                uid: caller.uid,
                os_sid: caller.os_sid.as_deref(),
                context: attribution,
                action: "next_vault_reload",
                ..Default::default()
            })?
        };

        let mut vaults_json = Vec::with_capacity(matched_vaults.len());
        let mut reloaded_count = 0usize;
        let mut unlocked_targets: Vec<(usize, Uuid, String)> = Vec::new();
        let mut ordered_slots: Vec<Option<Value>> = vec![None; matched_vaults.len()];

        for (idx, (vid, vname, was_unlocked)) in matched_vaults.into_iter().enumerate() {
            if !was_unlocked {
                ordered_slots[idx] = Some(json!({
                    "id": vid.hyphenated().to_string(),
                    "name": vname,
                    "status": "locked",
                    "reloaded": false,
                }));
            } else {
                unlocked_targets.push((idx, vid, vname));
            }
        }

        let map_status = |vid: Uuid,
                          vname: String,
                          status: crate::scoped::BrokerVaultReloadStatus|
         -> (Value, bool) {
            match status {
                crate::scoped::BrokerVaultReloadStatus::Reloaded { fingerprint, .. } => (
                    json!({
                        "id": vid.hyphenated().to_string(),
                        "name": vname,
                        "status": "reloaded",
                        "reloaded": true,
                        "fingerprint": fingerprint,
                    }),
                    true,
                ),
                crate::scoped::BrokerVaultReloadStatus::Unchanged
                | crate::scoped::BrokerVaultReloadStatus::CooldownSkipped => (
                    json!({
                        "id": vid.hyphenated().to_string(),
                        "name": vname,
                        "status": "unchanged",
                        "reloaded": false,
                    }),
                    false,
                ),
                crate::scoped::BrokerVaultReloadStatus::Locked => (
                    json!({
                        "id": vid.hyphenated().to_string(),
                        "name": vname,
                        "status": "locked",
                        "reloaded": false,
                    }),
                    false,
                ),
                crate::scoped::BrokerVaultReloadStatus::AuthFailed { .. } => (
                    json!({
                        "id": vid.hyphenated().to_string(),
                        "name": vname,
                        "status": "auth_failed",
                        "reloaded": false,
                        "detail": "External vault change could not be decrypted with the current key; kept existing unlocked snapshot.",
                    }),
                    false,
                ),
                crate::scoped::BrokerVaultReloadStatus::TransientError { detail, .. } => (
                    json!({
                        "id": vid.hyphenated().to_string(),
                        "name": vname,
                        "status": "transient_error",
                        "reloaded": false,
                        "detail": detail,
                    }),
                    false,
                ),
            }
        };

        if unlocked_targets.len() == 1 {
            let (idx, vid, vname) = unlocked_targets.pop().expect("len == 1");
            let status = self.check_and_reload_vault(vid, force, false).await;
            let (row, did_reload) = map_status(vid, vname, status);
            if did_reload {
                reloaded_count += 1;
            }
            ordered_slots[idx] = Some(row);
        } else if unlocked_targets.len() > 1 {
            let mut join_set = tokio::task::JoinSet::new();
            for (idx, vid, vname) in unlocked_targets {
                let broker = self.clone();
                join_set.spawn(async move {
                    let status = broker.check_and_reload_vault(vid, force, false).await;
                    (idx, vid, vname, status)
                });
            }
            while let Some(res) = join_set.join_next().await {
                if let Ok((idx, vid, vname, status)) = res {
                    let (row, did_reload) = map_status(vid, vname, status);
                    if did_reload {
                        reloaded_count += 1;
                    }
                    ordered_slots[idx] = Some(row);
                }
            }
        }

        for slot in ordered_slots.into_iter().flatten() {
            vaults_json.push(slot);
        }

        {
            let state = self.lock_state();
            let _ = state.activity.authorize(event_id, "Vault reload check");
            let _ = state.activity.finish(
                event_id,
                FinishActivity {
                    outcome: "Succeeded",
                    ..Default::default()
                },
            );
        }

        Ok(json!({
            "vaults": vaults_json,
            "reloaded_count": reloaded_count,
        }))
    }

    async fn handle_next_approval_status(
        &self,
        obj: &Map<String, Value>,
        ctx: &BrokerRequestContext,
    ) -> BrokerResult<Value> {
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
        if let Some((info, expires_in_secs)) = self.next_approvals().status(request_id) {
            return Ok(json!({
                "request_id": info.request_id.hyphenated().to_string(),
                "status": info.status.as_str(),
                "tier": info.tier,
                "summary": info.summary,
                "expires_in_secs": expires_in_secs,
            }));
        }

        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        if let Some(lookup) = self
            .owner_prompts()
            .status_for_caller(request_id, &caller_key)
        {
            return match lookup {
                OwnerPromptStatusLookup::CallerMismatch => Err(proto_err(
                    ErrorCode::Declined,
                    "request_id belongs to a different caller.",
                )
                .into()),
                OwnerPromptStatusLookup::Pending { remaining_sec } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "pending",
                    "expires_in_secs": remaining_sec,
                })),
                OwnerPromptStatusLookup::Denied { reason } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "denied",
                    "reason": reason,
                    "expires_in_secs": 0,
                })),
                OwnerPromptStatusLookup::Expired => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "expired",
                    "expires_in_secs": 0,
                })),
                OwnerPromptStatusLookup::AlreadyDelivered => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "consumed",
                    "expires_in_secs": 0,
                })),
                OwnerPromptStatusLookup::ApprovedVault {
                    uri,
                    field_uris,
                    group_path,
                    title,
                } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "approved",
                    "uri": uri,
                    "field_uris": field_uris,
                    "group_path": group_path,
                    "title": title,
                    "expires_in_secs": 0,
                })),
                OwnerPromptStatusLookup::ApprovedEphemeral {
                    ephemeral_ref,
                    expires_in_sec,
                    allowed_origins,
                } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "approved",
                    "ephemeral_ref": ephemeral_ref,
                    "expires_in_sec": expires_in_sec,
                    "expires_in_secs": expires_in_sec,
                    "allowed_origins": allowed_origins,
                })),
            };
        }

        if let Some(lookup) = self
            .remote_pending()
            .status_for_caller(request_id, &caller_key)
        {
            return match lookup {
                RemotePendingStatusLookup::CallerMismatch => Err(proto_err(
                    ErrorCode::Declined,
                    "request_id belongs to a different caller.",
                )
                .into()),
                RemotePendingStatusLookup::Pending {
                    remaining_sec,
                    routed_to,
                    tier,
                    summary,
                } => {
                    let mut out = json!({
                        "request_id": request_id.hyphenated().to_string(),
                        "status": "pending",
                        "routed_to": routed_to,
                        "expires_in_secs": remaining_sec,
                    });
                    if let Some(map) = out.as_object_mut() {
                        if let Some(t) = tier {
                            map.insert("tier".to_owned(), json!(t));
                        }
                        if let Some(s) = summary {
                            map.insert("summary".to_owned(), Value::String(s));
                        }
                    }
                    Ok(out)
                }
                RemotePendingStatusLookup::Denied { reason, routed_to } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "denied",
                    "reason": reason,
                    "routed_to": routed_to,
                    "expires_in_secs": 0,
                })),
                RemotePendingStatusLookup::Expired => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "expired",
                    "expires_in_secs": 0,
                })),
                RemotePendingStatusLookup::AlreadyDelivered => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "consumed",
                    "expires_in_secs": 0,
                })),
                RemotePendingStatusLookup::Failed { code, detail } => {
                    Err(proto_err(code, detail).into())
                }
                RemotePendingStatusLookup::ApprovedVault {
                    uri,
                    field_uris,
                    group_path,
                    title,
                    routed_to,
                } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "approved",
                    "uri": uri,
                    "field_uris": field_uris,
                    "group_path": group_path,
                    "title": title,
                    "routed_to": routed_to,
                    "expires_in_secs": 0,
                })),
                RemotePendingStatusLookup::ApprovedEphemeral {
                    ephemeral_ref,
                    expires_in_sec,
                    allowed_origins,
                    routed_to,
                } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "approved",
                    "ephemeral_ref": ephemeral_ref,
                    "expires_in_sec": expires_in_sec,
                    "expires_in_secs": expires_in_sec,
                    "allowed_origins": allowed_origins,
                    "routed_to": routed_to,
                })),
                RemotePendingStatusLookup::ApprovedJit {
                    tier,
                    summary,
                    routed_to,
                } => Ok(json!({
                    "request_id": request_id.hyphenated().to_string(),
                    "status": "approved",
                    "tier": tier,
                    "summary": summary,
                    "routed_to": routed_to,
                    "expires_in_secs": 0,
                })),
            };
        }

        Ok(json!({
            "request_id": request_id.hyphenated().to_string(),
            "status": "not_found",
            "expires_in_secs": 0,
        }))
    }

    async fn handle_next_request_vault_credential(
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
                "title",
                "reason",
                "group_path",
                "url",
                "allowed_origins",
                "fields",
                "vault",
                "wait_timeout_sec",
                "request_id",
                "target_user",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;
        self.check_allow_owner_prompts()?;

        let raw_title = req_nonempty_str(obj, "title")?;
        let title = sanitize_agent_display_text(raw_title, 120);
        if title.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "title must contain at least one printable character.",
            )
            .into());
        }

        let raw_reason = req_nonempty_str(obj, "reason")?;
        let reason = sanitize_agent_display_text(raw_reason, 500);
        if reason.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "reason must contain at least one printable character.",
            )
            .into());
        }

        let raw_group_path = req_nonempty_str(obj, "group_path")?;
        let group_path = validate_group_path(raw_group_path)
            .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
        let group_path_display = group_path.join("/");

        let url_opt = opt_string_field(obj, "url")?.map(str::to_owned);
        let url_origin = if let Some(ref raw_url) = url_opt {
            let parsed = url::Url::parse(raw_url)
                .map_err(|e| proto_err(ErrorCode::InvalidRequest, format!("Invalid url: {e}")))?;
            let host = parsed
                .host_str()
                .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "url missing host."))?;
            let port = parsed
                .port_or_known_default()
                .ok_or_else(|| proto_err(ErrorCode::InvalidRequest, "url missing port."))?;
            let raw_origin = format!("{}://{}:{}", parsed.scheme(), host, port);
            let norm = validate_prompt_origin(&raw_origin).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid url origin '{raw_url}': {e}"),
                )
            })?;
            Some(norm)
        } else {
            None
        };

        let raw_origins = match obj.get("allowed_origins") {
            Some(v) => parse_string_array(Some(v), "allowed_origins")?,
            None => Vec::new(),
        };
        if raw_origins.len() > 8 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "allowed_origins supports at most 8 entries.",
            )
            .into());
        }

        let mut allowed_origins: Vec<String> = Vec::new();
        for raw in &raw_origins {
            let norm = validate_prompt_origin(raw).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid allowed origin '{raw}': {e}"),
                )
            })?;
            if !allowed_origins.contains(&norm) {
                allowed_origins.push(norm);
            }
        }
        if let Some(ref uo) = url_origin {
            if allowed_origins.is_empty() {
                allowed_origins.push(uo.clone());
            } else if !allowed_origins.contains(uo) {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    format!("url origin '{uo}' must be included in allowed_origins."),
                )
                .into());
            }
        }
        if allowed_origins.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "At least one of 'url' or 'allowed_origins' is required.",
            )
            .into());
        }

        let raw_fields = parse_string_array(obj.get("fields"), "fields")?;
        if raw_fields.is_empty() || raw_fields.len() > 8 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "fields must contain between 1 and 8 valid field names.",
            )
            .into());
        }
        let mut fields = Vec::with_capacity(raw_fields.len());
        for raw_field in &raw_fields {
            let validated = validate_credential_field_name(raw_field)
                .map_err(|e| proto_err(ErrorCode::InvalidRequest, e.to_string()))?;
            if !fields.contains(&validated) {
                fields.push(validated);
            }
        }

        let preferred_vault_id = match opt_string_field(obj, "vault")? {
            Some(raw_vault) => {
                let state = self.lock_state();
                if let Ok(vid) = Uuid::parse_str(raw_vault) {
                    if state.workspace.registry.get(vid).is_some() {
                        Some(vid)
                    } else {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            format!("Vault '{raw_vault}' was not found."),
                        )
                        .into());
                    }
                } else {
                    let mut matches: Vec<Uuid> = state
                        .workspace
                        .registry
                        .registrations()
                        .iter()
                        .filter(|r| r.name == raw_vault)
                        .map(|r| r.id)
                        .collect();
                    if matches.is_empty() {
                        matches = state
                            .workspace
                            .registry
                            .registrations()
                            .iter()
                            .filter(|r| r.name.eq_ignore_ascii_case(raw_vault))
                            .map(|r| r.id)
                            .collect();
                    }
                    match matches.len() {
                        1 => Some(matches[0]),
                        0 => {
                            return Err(proto_err(
                                ErrorCode::InvalidRequest,
                                format!("Vault '{raw_vault}' was not found."),
                            )
                            .into());
                        }
                        _ => {
                            return Err(proto_err(
                                ErrorCode::InvalidRequest,
                                format!(
                                    "Vault name '{raw_vault}' is ambiguous; pass the vault UUID."
                                ),
                            )
                            .into());
                        }
                    }
                }
            }
            None => None,
        };

        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, OWNER_PROMPT_MAX_WAIT_SECS as i64) as u64)
            .unwrap_or(OWNER_PROMPT_DEFAULT_WAIT_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let target_user = opt_string_field(obj, "target_user")?;
        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);

        let vc_spec = VaultCredentialPromptSpec {
            group_path,
            group_path_display,
            title,
            reason,
            url: url_opt,
            allowed_origins,
            fields,
            preferred_vault_id,
        };
        let spec = OwnerPromptSpec::VaultCredential(vc_spec.clone());
        let scope_fingerprint = compute_prompt_fingerprint(&spec);

        // Attempt remote user routing BEFORE `is_headless_mode() && !is_owner_plane_enabled()`.
        let has_remote_or_existing = request_id.is_some()
            || target_user.is_some()
            || self.remote_users().default_target_user().is_some();

        let fallback_notice = if has_remote_or_existing {
            // Check existing remote pending first before checking writable vault (so retries work
            // cleanly and unknown explicit target_user still fails fast with InvalidRequest).
            let pre_target_check =
                if target_user.is_some() || self.remote_users().default_target_user().is_some() {
                    let _ = self.resolve_effective_remote_target(target_user)?;
                    Some(self.resolve_agent_writable_vault_for_remote(preferred_vault_id)?)
                } else {
                    None
                };
            let target_vault_id = pre_target_check.unwrap_or_else(Uuid::nil);
            let wire_spec = RemotePromptKindSpec::VaultCredential {
                title: vc_spec.title.clone(),
                reason: vc_spec.reason.clone(),
                group_path: vc_spec.group_path_display.clone(),
                url: vc_spec.url.clone(),
                allowed_origins: vc_spec.allowed_origins.clone(),
                fields: vc_spec.fields.clone(),
            };
            match self
                .dispatch_or_attach_remote(
                    target_user,
                    request_id,
                    &caller_key,
                    &caller_label,
                    scope_fingerprint,
                    RemotePendingKind::VaultCredential {
                        vault_id: target_vault_id,
                        spec: vc_spec.clone(),
                    },
                    wire_spec,
                    Duration::from_secs(wait_timeout_sec),
                )
                .await?
            {
                RemoteDispatchOutcome::Remote(res) => match res {
                    RemotePendingWaitResult::Approved {
                        outcome:
                            RemotePendingOutcome::VaultCredential {
                                uri,
                                field_uris,
                                group_path,
                                title,
                            },
                        routed_to,
                    } => {
                        return Ok(json!({
                            "status": "approved",
                            "uri": uri,
                            "field_uris": field_uris,
                            "group_path": group_path,
                            "title": title,
                            "routed_to": routed_to,
                        }));
                    }
                    RemotePendingWaitResult::Approved { .. } => {
                        return Err(proto_err(
                            ErrorCode::InvalidResponse,
                            "Unexpected remote prompt outcome kind.",
                        )
                        .into());
                    }
                    RemotePendingWaitResult::Pending {
                        request_id,
                        routed_to,
                        ..
                    } => {
                        return Ok(json!({
                            "status": "pending_approval",
                            "request_id": request_id.hyphenated().to_string(),
                            "routed_to": routed_to,
                        }));
                    }
                    RemotePendingWaitResult::Denied { reason } => {
                        return Err(proto_err(ErrorCode::Declined, reason).into());
                    }
                    RemotePendingWaitResult::Expired => {
                        return Err(proto_err(
                            ErrorCode::Expired,
                            "The remote credential prompt expired.",
                        )
                        .into());
                    }
                    RemotePendingWaitResult::AlreadyDelivered => {
                        return Err(proto_err(
                            ErrorCode::Expired,
                            "The credential prompt result was already delivered.",
                        )
                        .into());
                    }
                    RemotePendingWaitResult::ScopeMismatch => {
                        return Err(proto_err(
                            ErrorCode::InvalidRequest,
                            "request_id does not match the caller or credential prompt scope.",
                        )
                        .into());
                    }
                    RemotePendingWaitResult::Failed(code, msg) => {
                        return Err(proto_err(code, msg).into());
                    }
                },
                RemoteDispatchOutcome::UseLocal { fallback_notice } => fallback_notice,
            }
        } else {
            None
        };

        if self.is_headless_mode() && !self.is_owner_plane_enabled() {
            let detail = match fallback_notice {
                Some(notice) => format!(
                    "{notice} Owner credential prompts require Desktop UI or an active Headless Owner Plane."
                ),
                None => {
                    "Owner credential prompts require Desktop UI or an active Headless Owner Plane."
                        .to_owned()
                }
            };
            return Err(proto_err(ErrorCode::Unavailable, detail).into());
        }

        let mut response = match self
            .owner_prompts()
            .submit_or_wait(
                request_id,
                caller_key,
                caller_label,
                scope_fingerprint,
                spec,
                Duration::from_secs(wait_timeout_sec),
                || self.notify_state_changed(),
            )
            .await
        {
            OwnerPromptWaitResult::Approved(OwnerPromptOutcome::VaultCredential {
                uri,
                field_uris,
                group_path,
                title,
            }) => json!({
                "status": "approved",
                "uri": uri,
                "field_uris": field_uris,
                "group_path": group_path,
                "title": title,
            }),
            OwnerPromptWaitResult::Approved(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidResponse,
                    "Unexpected prompt outcome kind.",
                )
                .into());
            }
            OwnerPromptWaitResult::Pending { request_id, .. } => json!({
                "status": "pending_approval",
                "request_id": request_id.hyphenated().to_string(),
            }),
            OwnerPromptWaitResult::Denied(reason) => json!({
                "status": "denied",
                "reason": reason,
            }),
            OwnerPromptWaitResult::Expired => {
                return Err(proto_err(ErrorCode::Expired, "The credential prompt expired.").into());
            }
            OwnerPromptWaitResult::AlreadyDelivered => {
                return Err(proto_err(
                    ErrorCode::Expired,
                    "The credential prompt result was already delivered.",
                )
                .into());
            }
            OwnerPromptWaitResult::ScopeMismatch => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "request_id does not match the caller or credential prompt scope.",
                )
                .into());
            }
            OwnerPromptWaitResult::QueueFull => {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Too many pending owner prompts; try again shortly.",
                )
                .into());
            }
        };

        if let Some(notice) = fallback_notice {
            if let Some(map) = response.as_object_mut() {
                map.insert("fallback_notice".to_owned(), Value::String(notice));
            }
        }
        Ok(response)
    }

    async fn handle_next_prompt_ephemeral_secret(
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
                "title",
                "reason",
                "kind",
                "allowed_origins",
                "consumer_id",
                "wait_timeout_sec",
                "request_id",
                "target_user",
                "context",
                "token",
            ],
        )?;
        self.check_not_paused()?;
        self.check_allow_owner_prompts()?;

        let raw_title = req_nonempty_str(obj, "title")?;
        let title = sanitize_agent_display_text(raw_title, 120);
        if title.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "title must contain at least one printable character.",
            )
            .into());
        }

        let raw_reason = req_nonempty_str(obj, "reason")?;
        let reason = sanitize_agent_display_text(raw_reason, 500);
        if reason.is_empty() {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "reason must contain at least one printable character.",
            )
            .into());
        }

        let kind: EphemeralKind = req_nonempty_str(obj, "kind")?
            .parse()
            .map_err(|msg: String| proto_err(ErrorCode::InvalidRequest, msg))?;

        let raw_origins = parse_string_array(obj.get("allowed_origins"), "allowed_origins")?;
        if raw_origins.is_empty() || raw_origins.len() > 8 {
            return Err(proto_err(
                ErrorCode::InvalidRequest,
                "allowed_origins must contain between 1 and 8 valid origins.",
            )
            .into());
        }
        let mut allowed_origins = Vec::with_capacity(raw_origins.len());
        for raw in &raw_origins {
            let norm = validate_prompt_origin(raw).map_err(|e| {
                proto_err(
                    ErrorCode::InvalidRequest,
                    format!("Invalid allowed origin '{raw}': {e}"),
                )
            })?;
            if !allowed_origins.contains(&norm) {
                allowed_origins.push(norm);
            }
        }

        let consumer_id = match opt_string_field(obj, "consumer_id")? {
            Some(cid) => {
                if cid.len() > 128
                    || cid.contains('\0')
                    || cid.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "consumer_id must be 1..=128 printable characters.",
                    )
                    .into());
                }
                Some(cid.to_owned())
            }
            None => None,
        };

        let wait_timeout_sec = opt_i64_field(obj, "wait_timeout_sec")?
            .map(|v| v.clamp(0, OWNER_PROMPT_MAX_WAIT_SECS as i64) as u64)
            .unwrap_or(OWNER_PROMPT_DEFAULT_WAIT_SECS);
        let request_id = opt_uuid_field(obj, "request_id")?;
        let target_user = opt_string_field(obj, "target_user")?;
        let caller_key = derive_owner_prompt_caller_key(ctx, obj);
        let caller_label = derive_owner_prompt_caller_label(attribution);

        let eph_spec = EphemeralSecretPromptSpec {
            title,
            reason,
            kind,
            allowed_origins,
            consumer_id,
            ttl_sec: EPHEMERAL_SECRET_TTL_SECS,
        };
        let spec = OwnerPromptSpec::EphemeralSecret(eph_spec.clone());
        let scope_fingerprint = compute_prompt_fingerprint(&spec);

        // Attempt remote user routing BEFORE `is_headless_mode() && !is_owner_plane_enabled()`.
        let wire_spec = RemotePromptKindSpec::EphemeralSecret {
            title: eph_spec.title.clone(),
            reason: eph_spec.reason.clone(),
            secret_kind: eph_spec.kind.to_string(),
            allowed_origins: eph_spec.allowed_origins.clone(),
            consumer_id: eph_spec.consumer_id.clone(),
        };
        let fallback_notice = match self
            .dispatch_or_attach_remote(
                target_user,
                request_id,
                &caller_key,
                &caller_label,
                scope_fingerprint,
                RemotePendingKind::EphemeralSecret { spec: eph_spec },
                wire_spec,
                Duration::from_secs(wait_timeout_sec),
            )
            .await?
        {
            RemoteDispatchOutcome::Remote(res) => match res {
                RemotePendingWaitResult::Approved {
                    outcome:
                        RemotePendingOutcome::EphemeralSecret {
                            ephemeral_ref,
                            expires_at,
                            allowed_origins,
                        },
                    routed_to,
                } => {
                    let now = Instant::now();
                    let Some(remaining) = expires_at.checked_duration_since(now) else {
                        return Err(proto_err(
                            ErrorCode::Expired,
                            "The ephemeral secret expired before delivery.",
                        )
                        .into());
                    };
                    if remaining.is_zero() {
                        return Err(proto_err(
                            ErrorCode::Expired,
                            "The ephemeral secret expired before delivery.",
                        )
                        .into());
                    }
                    let expires_in_sec = remaining.as_secs().max(1);
                    return Ok(json!({
                        "status": "approved",
                        "ephemeral_ref": ephemeral_ref,
                        "expires_in_sec": expires_in_sec,
                        "allowed_origins": allowed_origins,
                        "routed_to": routed_to,
                    }));
                }
                RemotePendingWaitResult::Approved { .. } => {
                    return Err(proto_err(
                        ErrorCode::InvalidResponse,
                        "Unexpected remote prompt outcome kind.",
                    )
                    .into());
                }
                RemotePendingWaitResult::Pending {
                    request_id,
                    routed_to,
                    ..
                } => {
                    return Ok(json!({
                        "status": "pending_approval",
                        "request_id": request_id.hyphenated().to_string(),
                        "routed_to": routed_to,
                    }));
                }
                RemotePendingWaitResult::Denied { reason } => {
                    return Err(proto_err(ErrorCode::Declined, reason).into());
                }
                RemotePendingWaitResult::Expired => {
                    return Err(proto_err(
                        ErrorCode::Expired,
                        "The remote ephemeral secret prompt expired.",
                    )
                    .into());
                }
                RemotePendingWaitResult::AlreadyDelivered => {
                    return Err(proto_err(
                        ErrorCode::Expired,
                        "The ephemeral secret reference was already delivered.",
                    )
                    .into());
                }
                RemotePendingWaitResult::ScopeMismatch => {
                    return Err(proto_err(
                        ErrorCode::InvalidRequest,
                        "request_id does not match the caller or ephemeral prompt scope.",
                    )
                    .into());
                }
                RemotePendingWaitResult::Failed(code, msg) => {
                    return Err(proto_err(code, msg).into());
                }
            },
            RemoteDispatchOutcome::UseLocal { fallback_notice } => fallback_notice,
        };

        if self.is_headless_mode() && !self.is_owner_plane_enabled() {
            let detail = match fallback_notice {
                Some(notice) => format!(
                    "{notice} Ephemeral secret prompts require Desktop UI or an active Headless Owner Plane."
                ),
                None => {
                    "Ephemeral secret prompts require Desktop UI or an active Headless Owner Plane."
                        .to_owned()
                }
            };
            return Err(proto_err(ErrorCode::Unavailable, detail).into());
        }

        let mut response = match self
            .owner_prompts()
            .submit_or_wait(
                request_id,
                caller_key,
                caller_label,
                scope_fingerprint,
                spec,
                Duration::from_secs(wait_timeout_sec),
                || self.notify_state_changed(),
            )
            .await
        {
            OwnerPromptWaitResult::Approved(OwnerPromptOutcome::EphemeralSecret {
                ephemeral_ref,
                expires_at,
                allowed_origins,
            }) => {
                let now = Instant::now();
                let Some(remaining) = expires_at.checked_duration_since(now) else {
                    return Err(proto_err(
                        ErrorCode::Expired,
                        "The ephemeral secret expired before delivery.",
                    )
                    .into());
                };
                if remaining.is_zero() {
                    return Err(proto_err(
                        ErrorCode::Expired,
                        "The ephemeral secret expired before delivery.",
                    )
                    .into());
                }
                let expires_in_sec = remaining.as_secs().max(1);
                json!({
                    "status": "approved",
                    "ephemeral_ref": ephemeral_ref,
                    "expires_in_sec": expires_in_sec,
                    "allowed_origins": allowed_origins,
                })
            }
            OwnerPromptWaitResult::Approved(_) => {
                return Err(proto_err(
                    ErrorCode::InvalidResponse,
                    "Unexpected prompt outcome kind.",
                )
                .into());
            }
            OwnerPromptWaitResult::Pending { request_id, .. } => json!({
                "status": "pending_approval",
                "request_id": request_id.hyphenated().to_string(),
            }),
            OwnerPromptWaitResult::Denied(reason) => json!({
                "status": "denied",
                "reason": reason,
            }),
            OwnerPromptWaitResult::Expired => {
                return Err(
                    proto_err(ErrorCode::Expired, "The ephemeral secret prompt expired.").into(),
                );
            }
            OwnerPromptWaitResult::AlreadyDelivered => {
                return Err(proto_err(
                    ErrorCode::Expired,
                    "The ephemeral secret reference was already delivered.",
                )
                .into());
            }
            OwnerPromptWaitResult::ScopeMismatch => {
                return Err(proto_err(
                    ErrorCode::InvalidRequest,
                    "request_id does not match the caller or ephemeral prompt scope.",
                )
                .into());
            }
            OwnerPromptWaitResult::QueueFull => {
                return Err(proto_err(
                    ErrorCode::Busy,
                    "Too many pending owner prompts; try again shortly.",
                )
                .into());
            }
        };

        if let Some(notice) = fallback_notice {
            if let Some(map) = response.as_object_mut() {
                map.insert("fallback_notice".to_owned(), Value::String(notice));
            }
        }
        Ok(response)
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
                "remote_users": {
                    "aliases": [],
                    "default_target_user": null,
                },
                "remote_receiver": null,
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

        drop(state);
        let remote_store = self.remote_users();
        let remote_aliases = remote_store.list_non_secret_aliases();
        let default_target_user = remote_store.default_target_user();
        let remote_receiver = self.remote_receiver_summary();

        Ok(json!({
            "agent_paused": false,
            "headless_mode": self.is_headless_mode(),
            "unlocked_vault_count": unlocked_vault_count,
            "total_vault_count": total_vault_count,
            "startup_retrying_count": startup_retrying_count,
            "vaults": vaults,
            "remote_users": {
                "aliases": remote_aliases,
                "default_target_user": default_target_user,
            },
            "remote_receiver": remote_receiver,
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

        let consumer_pipe = if let Some(configured) = self.consumer_endpoint() {
            configured
        } else {
            match keeper_platform::ipc::default_consumer_endpoint(&data_dir) {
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
    ".bat", ".cmd", ".ps1", ".psm1", ".psd1", ".sh", ".bash", ".zsh", ".ksh", ".fish", ".vbs",
    ".vbe", ".js", ".jse", ".mjs", ".cjs", ".wsf", ".hta", ".py", ".pyw", ".pyz", ".rb", ".pl",
    ".jar", ".msi", ".msp", ".msc", ".cpl", ".scr", ".pif", ".lnk",
];

/// Environment variables that hijack dynamic loaders, command wrappers, PATH lookup, or
/// interpreter hooks; any Tier 2 request supplying these in `extra_env` must never auto-approve.
const TIER2_BLOCKED_AUTONOMOUS_EXTRA_ENV: &[&str] = &[
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_RUNTIME_DIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "GCONV_PATH",
    "LOCPATH",
    "OPENSSL_CONF",
    "OPENSSL_ENGINES",
    "OPENSSL_MODULES",
    "GIT_CONFIG",
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "GIT_EXEC_PATH",
    "GIT_ASKPASS",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SEQUENCE_EDITOR",
    "GIT_TEMPLATE_DIR",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "PAGER",
    "EDITOR",
    "VISUAL",
    "RUSTC",
    "RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "RUSTFLAGS",
    "CARGO_ENCODED_RUSTFLAGS",
    "CARGO_BUILD_RUSTFLAGS",
    "CARGO_BUILD_RUSTC",
    "CARGO_BUILD_RUSTC_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
    "CARGO_HOME",
    "RUSTUP_HOME",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PYTHONHOME",
    "NODE_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "RUBYLIB",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "GLIBC_TUNABLES",
    "DOTNET_STARTUP_HOOKS",
    "IFS",
];

const TIER2_BLOCKED_AUTONOMOUS_EXTRA_ENV_PREFIXES: &[&str] = &[
    "GIT_CONFIG_",
    "CARGO_TARGET_",
    "LD_",
    "DYLD_",
    "COR_",
    "CORECLR_",
];

pub(crate) fn is_blocked_tier2_autonomous_env_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    TIER2_BLOCKED_AUTONOMOUS_EXTRA_ENV
        .iter()
        .any(|blocked| upper == *blocked)
        || TIER2_BLOCKED_AUTONOMOUS_EXTRA_ENV_PREFIXES
            .iter()
            .any(|prefix| upper.starts_with(prefix))
}

fn has_blocked_tier2_autonomous_env(extra_env: &BTreeMap<String, String>) -> bool {
    extra_env
        .keys()
        .any(|k| is_blocked_tier2_autonomous_env_key(k))
}

/// Returns `true` when a Tier 2 command (`next_run_command` or legacy `LocalCommand`/
/// `NetworkedCommand`) qualifies for Autonomous Sandbox auto-approval:
/// - Respects `entry.policy_hints.tier` (`None` or `Some(PreferredTier::Run)` only)
/// - Rejects any blocked shell/interpreter/LOLBin (`keeper_policy::is_blocked_tier2_interpreter`)
///   and any script/launcher extension on both the requested command and its canonical target
/// - Rejects relative paths, drive-relative paths (`C:tool.exe`), UNC/device paths, NTFS ADS,
///   temp directories, and Unix `#!` shebang scripts
/// - Requires a real native binary residing inside non-user-writable trusted system roots or
///   the explicit standard CLI install-root allowlist (`C:\opt\bin`, Chocolatey/WinGet/Programs,
///   `.cargo/bin`, `.local/bin`, `go/bin`, Homebrew).
pub(crate) fn is_tier2_autonomous_eligible(
    raw_executable: &str,
    preferred_tier: Option<PreferredTier>,
) -> bool {
    if !matches!(preferred_tier, None | Some(PreferredTier::Run)) {
        return false;
    }
    is_tier2_autonomous_executable_allowed(raw_executable)
}

/// Validates that `raw_executable` resolves to a real, non-interpreter, native executable inside
/// trusted system roots or explicit standard CLI install roots (never temp/workspace/Downloads).
pub(crate) fn is_tier2_autonomous_executable_allowed(raw_executable: &str) -> bool {
    resolve_tier2_autonomous_executable(raw_executable).is_some()
}

/// Resolves and validates `raw_executable` for Tier 2 Autonomous Sandbox auto-approval,
/// returning the canonical executable path string when allowed.
pub(crate) fn resolve_tier2_autonomous_executable(raw_executable: &str) -> Option<String> {
    resolve_tier2_autonomous_executable_inner(raw_executable, true)
}

/// Strict system-root-only variant used by legacy `scoped.rs` callers (`LocalCommand` /
/// `NetworkedCommand` / bound actions) so legacy grants never widen beyond OS-managed roots.
pub(crate) fn resolve_tier2_autonomous_system_executable(raw_executable: &str) -> Option<String> {
    resolve_tier2_autonomous_executable_inner(raw_executable, false)
}

fn resolve_tier2_autonomous_executable_inner(
    raw_executable: &str,
    allow_cli_install_roots: bool,
) -> Option<String> {
    let trimmed = raw_executable.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    // Reject UNC paths (`\\`, `//`, `/\`, `\/`) and NT/Win32 device paths (`\??\`, `/??/`, `\?/`, `/?\`)
    // BEFORE calling `resolve_executable_on_path` so no outbound SMB probe can ever occur.
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2
        && matches!(
            (bytes[0], bytes[1]),
            (b'\\', b'\\')
                | (b'/', b'/')
                | (b'/', b'\\')
                | (b'\\', b'/')
                | (b'\\', b'?')
                | (b'/', b'?')
        )
    {
        return None;
    }
    // Reject relative paths containing separators (`./tool`, `../tool`, `sub/tool`), dot-segments
    // (`Component::CurDir` / `Component::ParentDir`), and Windows drive-relative paths or ADS.
    let raw_path = Path::new(trimmed);
    if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains(':'))
        && !raw_path.is_absolute()
    {
        return None;
    }
    if raw_path.components().any(|c| {
        matches!(
            c,
            std::path::Component::CurDir | std::path::Component::ParentDir
        )
    }) {
        return None;
    }
    #[cfg(windows)]
    {
        if (trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains(':'))
            && keeper_platform::paths::strip_extended_length_prefix(trimmed).is_err()
        {
            return None;
        }
    }

    let base = keeper_policy::normalize_executable_name(trimmed)?;
    if keeper_policy::is_blocked_tier2_interpreter(&base) || has_blocked_script_extension(&base) {
        return None;
    }

    // Use the exact same PATH resolver as `run_tier2_command` to prevent PATH discrepancies.
    let candidate = keeper_platform::paths::resolve_executable_on_path(trimmed)?;
    if is_inside_temp_dir(&candidate) {
        return None;
    }
    let canonical = std::fs::canonicalize(&candidate).ok()?;
    let meta = std::fs::metadata(&canonical).ok()?;
    if !meta.is_file() {
        return None;
    }

    #[cfg(windows)]
    {
        use keeper_platform::paths::windows_paths::verify_trusted_executable;
        use keeper_platform::paths::{strip_extended_length_prefix, TrustedRootConfig};

        let raw_canon = canonical.to_str()?;
        let normalized_str = raw_canon.replace('/', "\\");
        let clean = strip_extended_length_prefix(&normalized_str).ok()?;
        // Reject UNC paths and NTFS Alternate Data Streams (`:` anywhere after drive prefix).
        if clean.starts_with(r"\\") || clean.get(2..).is_some_and(|rest| rest.contains(':')) {
            return None;
        }
        let canon_base = keeper_policy::normalize_executable_name(clean)?;
        if keeper_policy::is_blocked_tier2_interpreter(&canon_base)
            || has_blocked_script_extension(&canon_base)
        {
            return None;
        }
        if !(canon_base.ends_with(".exe") || canon_base.ends_with(".com")) {
            return None;
        }
        if is_inside_temp_dir(Path::new(clean)) {
            return None;
        }
        // Verify PE `MZ` header for both `.exe` and `.com` to reject disguised scripts/non-executables.
        if !has_windows_pe_magic(&canonical) {
            return None;
        }
        // Allow either (1) strict verified trusted system root (`System32`/`SysWOW64`/`Program Files`),
        // or (2) explicit standard CLI install-root allowlist (never workspace/Downloads/Desktop/temp).
        let system_roots = TrustedRootConfig::from_env()
            .unwrap_or_else(|_| TrustedRootConfig::default_windows_roots());
        let in_verified_system_root = verify_trusted_executable(clean, &system_roots).is_ok();
        if !in_verified_system_root
            && !(allow_cli_install_roots && is_in_windows_cli_install_roots(Path::new(clean)))
        {
            return None;
        }
        Some(clean.to_owned())
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        const UNIX_TRUSTED_BIN_ROOTS: &[&str] = &[
            "/usr/bin/",
            "/usr/sbin/",
            "/bin/",
            "/sbin/",
            "/usr/local/bin/",
            "/usr/local/sbin/",
        ];
        const UNIX_TRUSTED_DIRECT_ROOTS: &[&str] = &[
            "/usr/bin/",
            "/usr/sbin/",
            "/bin/",
            "/sbin/",
            "/usr/local/bin/",
            "/usr/local/sbin/",
            "/opt/",
        ];
        const UNIX_TRUSTED_SYMLINK_TARGET_ROOTS: &[&str] =
            &["/usr/lib/", "/usr/lib64/", "/usr/libexec/"];
        const UNIX_MULTICALL_COREUTILS_TARGETS: &[&str] =
            &["coreutils", "uutils", "uutils-coreutils", "rust-coreutils"];

        let canon_str = canonical.to_str()?;
        let canon_base = keeper_policy::normalize_executable_name(canon_str)?;
        let is_multicall_coreutils_target = UNIX_MULTICALL_COREUTILS_TARGETS
            .iter()
            .any(|&target| target == canon_base);
        if has_blocked_script_extension(&canon_base)
            || (!is_multicall_coreutils_target
                && keeper_policy::is_blocked_tier2_interpreter(&canon_base))
        {
            return None;
        }
        if (meta.mode() & 0o111) == 0 || (meta.mode() & 0o002) != 0 {
            return None;
        }
        if is_inside_temp_dir(&canonical) {
            return None;
        }
        // Strictly reject `#!` shebang scripts and require a native ELF/Mach-O executable header.
        if !has_unix_native_binary_magic(&canonical) {
            return None;
        }
        let canonical_root_owned = meta.uid() == 0
            && (meta.mode() & 0o022) == 0
            && verify_root_owned_path_resolution(&canonical, &canonical);
        let canonical_in_direct_root = canonical_root_owned
            && UNIX_TRUSTED_DIRECT_ROOTS
                .iter()
                .any(|root| canon_str.starts_with(root));
        let canonical_in_lib_target_root = canonical_root_owned
            && UNIX_TRUSTED_SYMLINK_TARGET_ROOTS
                .iter()
                .any(|root| canon_str.starts_with(root));

        // Preserve verified root-owned system bin symlinks (e.g. Ubuntu 26.04 `coreutils-from-uutils`
        // `/usr/bin/sort -> /usr/lib/cargo/bin/coreutils/...`) by walking every symlink hop and
        // directory component from `/` to `canonical`. This keeps `argv[0]` applet dispatch intact
        // while closing intermediate-hop TOCTOU and restricting `/usr/lib*`/`/usr/libexec/` and
        // multicall `coreutils` strictly to verified non-blocked system bin applets.
        if let Some(cand_str) = (canonical_in_direct_root || canonical_in_lib_target_root)
            .then(|| candidate.to_str())
            .flatten()
            .filter(|s| {
                candidate.is_absolute()
                    && !candidate.components().any(|c| {
                        matches!(
                            c,
                            std::path::Component::CurDir | std::path::Component::ParentDir
                        )
                    })
                    && UNIX_TRUSTED_BIN_ROOTS
                        .iter()
                        .any(|root| s.starts_with(root))
                    && keeper_policy::normalize_executable_name(s).is_some_and(|cand_base| {
                        !keeper_policy::is_blocked_tier2_interpreter(&cand_base)
                            && !has_blocked_script_extension(&cand_base)
                    })
                    && verify_root_owned_path_resolution(&candidate, &canonical)
            })
        {
            return Some(cand_str.to_owned());
        }

        // Never fall through to executing a multicall `coreutils` binary directly by its
        // canonical path (which would lose `argv[0]` applet pinning and allow `coreutils env`).
        if is_multicall_coreutils_target {
            return None;
        }
        if !canonical_in_direct_root
            && !(allow_cli_install_roots && is_in_unix_cli_install_roots(&canonical))
        {
            return None;
        }
        Some(canon_str.to_owned())
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = canonical;
        None
    }
}

#[cfg(windows)]
fn has_windows_pe_magic(path: &Path) -> bool {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 2];
    f.read_exact(&mut magic).is_ok() && magic == *b"MZ"
}

#[cfg(unix)]
fn has_unix_native_binary_magic(path: &Path) -> bool {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    // Explicitly reject `#!` shebang scripts.
    if magic[0] == b'#' && magic[1] == b'!' {
        return false;
    }
    // ELF (`\x7fELF`) or Mach-O (32/64-bit, big/little endian, fat/universal).
    magic == *b"\x7fELF"
        || matches!(
            magic,
            [0xfe, 0xed, 0xfa, 0xce]
                | [0xce, 0xfa, 0xed, 0xfe]
                | [0xfe, 0xed, 0xfa, 0xcf]
                | [0xcf, 0xfa, 0xed, 0xfe]
                | [0xca, 0xfe, 0xba, 0xbe]
                | [0xbe, 0xba, 0xfe, 0xca]
        )
}

#[cfg(unix)]
fn verify_root_owned_path_resolution(start: &Path, expected_canonical: &Path) -> bool {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::os::unix::fs::MetadataExt;

    const MAX_SYMLINK_HOPS: usize = 16;

    if !start.is_absolute() {
        return false;
    }
    let Ok(root_meta) = std::fs::metadata("/") else {
        return false;
    };
    if !root_meta.is_dir() || root_meta.uid() != 0 || (root_meta.mode() & 0o022) != 0 {
        return false;
    }

    let mut cur = PathBuf::from("/");
    let mut pending: VecDeque<OsString> = VecDeque::new();
    for comp in start.components() {
        match comp {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::ParentDir => pending.push_back(OsString::from("..")),
            std::path::Component::Normal(seg) => pending.push_back(seg.to_os_string()),
            std::path::Component::Prefix(_) => return false,
        }
    }
    if pending.is_empty() {
        return false;
    }

    let mut hops: usize = 0;
    let mut verified_final_file = false;
    while let Some(seg) = pending.pop_front() {
        verified_final_file = false;
        if seg == "." {
            continue;
        }
        if seg == ".." {
            cur.pop();
            let Ok(parent_meta) = std::fs::metadata(&cur) else {
                return false;
            };
            if !parent_meta.is_dir() || parent_meta.uid() != 0 || (parent_meta.mode() & 0o022) != 0
            {
                return false;
            }
            continue;
        }

        cur.push(&seg);
        let Ok(lmeta) = std::fs::symlink_metadata(&cur) else {
            return false;
        };
        if lmeta.uid() != 0 {
            return false;
        }
        if lmeta.file_type().is_symlink() {
            hops += 1;
            if hops > MAX_SYMLINK_HOPS {
                return false;
            }
            let Ok(target) = std::fs::read_link(&cur) else {
                return false;
            };
            cur.pop();
            if target.is_absolute() {
                cur = PathBuf::from("/");
            }
            let mut target_segs: Vec<OsString> = Vec::new();
            for comp in target.components() {
                match comp {
                    std::path::Component::RootDir | std::path::Component::CurDir => {}
                    std::path::Component::ParentDir => target_segs.push(OsString::from("..")),
                    std::path::Component::Normal(s) => target_segs.push(s.to_os_string()),
                    std::path::Component::Prefix(_) => return false,
                }
            }
            for tseg in target_segs.into_iter().rev() {
                pending.push_front(tseg);
            }
        } else if pending.is_empty() {
            if !lmeta.is_file() || (lmeta.mode() & 0o022) != 0 {
                return false;
            }
            verified_final_file = true;
        } else if !lmeta.is_dir() || (lmeta.mode() & 0o022) != 0 {
            return false;
        }
    }

    verified_final_file && cur == expected_canonical
}

#[cfg(windows)]
fn is_symlink_or_reparse(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            meta.file_type().is_symlink()
                || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        }
        Err(_) => true,
    }
}

#[cfg(windows)]
fn verify_non_reparse_subdir(base: &Path, subcomponents: &[&str]) -> Option<PathBuf> {
    let canon_base = std::fs::canonicalize(base).ok()?;
    let mut curr = canon_base.clone();
    for part in subcomponents {
        curr = curr.join(part);
        if is_symlink_or_reparse(&curr) {
            return None;
        }
    }
    let canon_root = std::fs::canonicalize(&curr).ok()?;
    if is_inside_temp_dir(&canon_root) {
        return None;
    }
    let norm_base = normalize_windows_cmp_path(&canon_base);
    let norm_root = normalize_windows_cmp_path(&canon_root);
    if !norm_root
        .strip_prefix(&norm_base)
        .is_some_and(|rest| rest.starts_with('\\'))
    {
        return None;
    }
    Some(canon_root)
}

#[cfg(windows)]
fn is_in_windows_cli_install_roots(path: &Path) -> bool {
    // `(canonical_root, require_nested_app_subdir)` — e.g. `%LOCALAPPDATA%\Programs` requires
    // at least `<AppDir>\<exe>` so loose droppers in `%LOCALAPPDATA%\Programs\evil.exe` fail.
    let mut allowed_roots: Vec<(PathBuf, bool)> = Vec::new();
    if let Some(root) = verify_non_reparse_subdir(Path::new(r"C:\opt"), &["bin"]) {
        allowed_roots.push((root, false));
    }
    if let Some(pd) = std::env::var_os("ProgramData") {
        if let Some(root) = verify_non_reparse_subdir(&PathBuf::from(pd), &["chocolatey", "bin"]) {
            allowed_roots.push((root, false));
        }
    } else if let Some(root) =
        verify_non_reparse_subdir(Path::new(r"C:\ProgramData"), &["chocolatey", "bin"])
    {
        allowed_roots.push((root, false));
    }
    if let Some(profile) = std::env::var_os("USERPROFILE") {
        let home = PathBuf::from(profile);
        for sub in [
            &[".cargo", "bin"][..],
            &[".local", "bin"][..],
            &["go", "bin"][..],
        ] {
            if let Some(root) = verify_non_reparse_subdir(&home, sub) {
                allowed_roots.push((root, false));
            }
        }
    }
    if let Some(local_app) = std::env::var_os("LOCALAPPDATA") {
        let la = PathBuf::from(local_app);
        if let Some(root) = verify_non_reparse_subdir(&la, &["Programs"]) {
            allowed_roots.push((root, true));
        }
        for sub in [
            &["Microsoft", "WinGet", "Packages"][..],
            &["Microsoft", "WinGet", "Links"][..],
        ] {
            if let Some(root) = verify_non_reparse_subdir(&la, sub) {
                allowed_roots.push((root, false));
            }
        }
    }
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        let ch_base = PathBuf::from(cargo_home);
        if let Some(root) = verify_non_reparse_subdir(&ch_base, &["bin"]) {
            allowed_roots.push((root, false));
        }
    }

    let norm_target = normalize_windows_cmp_path(path);
    allowed_roots.iter().any(|(root, require_nested)| {
        let norm_root = normalize_windows_cmp_path(root);
        let Some(rest) = norm_target
            .strip_prefix(&norm_root)
            .and_then(|r| r.strip_prefix('\\'))
        else {
            return false;
        };
        if *require_nested {
            rest.contains('\\')
        } else {
            !rest.is_empty()
        }
    })
}

#[cfg(unix)]
fn verify_non_symlink_subdir(base: &Path, subcomponents: &[&str]) -> Option<PathBuf> {
    let canon_base = std::fs::canonicalize(base).ok()?;
    let mut curr = canon_base.clone();
    for part in subcomponents {
        curr = curr.join(part);
        let meta = std::fs::symlink_metadata(&curr).ok()?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return None;
        }
    }
    let canon_root = std::fs::canonicalize(&curr).ok()?;
    if is_inside_temp_dir(&canon_root) || !canon_root.starts_with(&canon_base) {
        return None;
    }
    Some(canon_root)
}

#[cfg(unix)]
fn is_in_unix_cli_install_roots(path: &Path) -> bool {
    let mut allowed_roots: Vec<PathBuf> = Vec::new();
    for (base, sub) in [
        (Path::new("/home/linuxbrew"), &[".linuxbrew", "bin"][..]),
        (Path::new("/home/linuxbrew"), &[".linuxbrew", "Cellar"][..]),
        (Path::new("/opt/homebrew"), &["bin"][..]),
        (Path::new("/opt/homebrew"), &["Cellar"][..]),
    ] {
        if let Some(root) = verify_non_symlink_subdir(base, sub) {
            allowed_roots.push(root);
        }
    }
    if let Some(home) = std::env::var_os("HOME") {
        let h = PathBuf::from(home);
        for sub in [
            &[".cargo", "bin"][..],
            &[".local", "bin"][..],
            &["go", "bin"][..],
        ] {
            if let Some(root) = verify_non_symlink_subdir(&h, sub) {
                allowed_roots.push(root);
            }
        }
    }
    if let Some(cargo_home) = std::env::var_os("CARGO_HOME") {
        if let Some(root) = verify_non_symlink_subdir(&PathBuf::from(cargo_home), &["bin"]) {
            allowed_roots.push(root);
        }
    }
    allowed_roots.iter().any(|root| path.starts_with(root))
}

fn has_blocked_script_extension(lower_basename: &str) -> bool {
    TIER2_BLOCKED_SCRIPT_EXTENSIONS
        .iter()
        .any(|ext| lower_basename.ends_with(ext))
}

fn is_inside_temp_dir(path: &Path) -> bool {
    let mut temp_roots: Vec<PathBuf> = Vec::new();
    let sys_tmp = std::env::temp_dir();
    temp_roots.push(sys_tmp.clone());
    if let Ok(canon_tmp) = std::fs::canonicalize(&sys_tmp) {
        temp_roots.push(canon_tmp);
    }

    #[cfg(windows)]
    {
        for env_key in ["TEMP", "TMP"] {
            if let Some(val) = std::env::var_os(env_key) {
                let p = PathBuf::from(val);
                if let Ok(c) = std::fs::canonicalize(&p) {
                    temp_roots.push(c);
                }
                temp_roots.push(p);
            }
        }
        if let Ok(sys_root) = std::env::var("SystemRoot") {
            let trimmed = sys_root.trim_end_matches(['\\', '/']);
            temp_roots.push(PathBuf::from(format!(r"{trimmed}\Temp")));
        }
        temp_roots.push(PathBuf::from(r"C:\Windows\Temp"));

        let norm_target = normalize_windows_cmp_path(path);
        temp_roots.iter().any(|root| {
            let norm_root = normalize_windows_cmp_path(root);
            !norm_root.is_empty()
                && (norm_target == norm_root
                    || norm_target
                        .strip_prefix(&norm_root)
                        .is_some_and(|rest| rest.starts_with('\\')))
        })
    }

    #[cfg(unix)]
    {
        for fixed in ["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/run/user"] {
            let p = PathBuf::from(fixed);
            if let Ok(c) = std::fs::canonicalize(&p) {
                temp_roots.push(c);
            }
            temp_roots.push(p);
        }
        if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
            let p = PathBuf::from(runtime_dir);
            if let Ok(c) = std::fs::canonicalize(&p) {
                temp_roots.push(c);
            }
            temp_roots.push(p);
        }
        temp_roots.iter().any(|root| path.starts_with(root))
    }

    #[cfg(not(any(windows, unix)))]
    {
        temp_roots.iter().any(|root| path.starts_with(root))
    }
}

#[cfg(windows)]
fn normalize_windows_cmp_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let stripped = s.strip_prefix(r"\\?\").unwrap_or(&s);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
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

fn is_ephemeral_uri_prefix(raw: &str) -> bool {
    raw.trim()
        .to_ascii_lowercase()
        .starts_with(KP_EPH_URI_SCHEME)
}

fn derive_owner_prompt_caller_key(ctx: &BrokerRequestContext, obj: &Map<String, Value>) -> String {
    let principal = match ctx
        .caller
        .os_sid
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(sid) => format!("sid:{sid}"),
        None => format!("uid:{}", ctx.caller.uid),
    };
    let client_tag = if !ctx.client_key.is_empty()
        && ctx.client_key != "default"
        && !ctx.client_key.starts_with("pid:")
    {
        format!("|client:{}", ctx.client_key)
    } else {
        String::new()
    };
    let token_tag = obj
        .get("token")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|t| format!("|tok:{}", sha256_hex(t.as_bytes())))
        .unwrap_or_default();
    format!("{principal}{client_tag}{token_tag}")
}

fn derive_owner_prompt_caller_label(attribution: &Attribution) -> String {
    let chat = attribution
        .chat
        .as_deref()
        .map(|s| sanitize_agent_display_text(s, 48))
        .filter(|s| !s.is_empty());
    let model = attribution
        .model
        .as_deref()
        .map(|s| sanitize_agent_display_text(s, 48))
        .filter(|s| !s.is_empty());
    match (chat, model) {
        (Some(c), Some(m)) => sanitize_agent_display_text(&format!("{c} ({m})"), 80),
        (Some(c), None) => c,
        (None, Some(m)) => m,
        (None, None) => "MCP Agent".to_owned(),
    }
}

fn compute_prompt_fingerprint(spec: &OwnerPromptSpec) -> [u8; 32] {
    let serialized = serde_json::to_vec(spec).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(b"keeper-owner-prompt-v1\0");
    hasher.update(&serialized);
    hasher.finalize().into()
}

enum RemoteDispatchOutcome {
    Remote(RemotePendingWaitResult),
    UseLocal { fallback_notice: Option<String> },
}

fn map_remote_user_store_error(alias: &str, err: RemoteUserError) -> BrokerError {
    match err {
        RemoteUserError::Config(e) => proto_err(
            ErrorCode::InvalidRequest,
            format!("Invalid remote user '{alias}': {e}"),
        )
        .into(),
        RemoteUserError::NotFound(_) => proto_err(
            ErrorCode::InvalidRequest,
            format!("Remote user '{alias}' is not paired."),
        )
        .into(),
        RemoteUserError::IntegrityMismatch(_) => proto_err(
            ErrorCode::InvalidRequest,
            format!("Remote user '{alias}' failed metadata integrity verification."),
        )
        .into(),
        RemoteUserError::Keyring(msg) | RemoteUserError::Storage(msg) => {
            proto_err(ErrorCode::Unavailable, msg).into()
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_remote_poll_task(
    weak_broker: std::sync::Weak<crate::scoped::ScopedBrokerInner>,
    local_request_id: Uuid,
    alias: String,
    client_cfg: RemoteClientConfig,
    remote_prompt_id: Uuid,
    retrieval_nonce: Zeroizing<String>,
    deadline: Instant,
    caller_key: String,
    caller_label: String,
    kind: RemotePendingKind,
    mut cancel_rx: watch::Receiver<bool>,
) {
    loop {
        if *cancel_rx.borrow() {
            let _ = timeout(
                Duration::from_secs(3),
                cancel_remote_prompt(&client_cfg, remote_prompt_id, retrieval_nonce.as_str()),
            )
            .await;
            return;
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(broker) = ScopedBroker::upgrade_weak(&weak_broker) {
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, RemotePendingState::Expired);
            }
            let _ = timeout(
                Duration::from_secs(3),
                cancel_remote_prompt(&client_cfg, remote_prompt_id, retrieval_nonce.as_str()),
            )
            .await;
            return;
        }

        let remaining = deadline.saturating_duration_since(now);
        let wait_secs = remaining.as_secs().min(REMOTE_LONG_POLL_MAX_SECS);

        let poll_res = tokio::select! {
            _ = cancel_rx.changed() => {
                if *cancel_rx.borrow() {
                    let _ = timeout(
                        Duration::from_secs(3),
                        cancel_remote_prompt(&client_cfg, remote_prompt_id, retrieval_nonce.as_str()),
                    ).await;
                    return;
                }
                continue;
            }
            res = poll_remote_prompt(&client_cfg, remote_prompt_id, retrieval_nonce.as_str(), wait_secs) => res,
        };

        let Some(broker) = ScopedBroker::upgrade_weak(&weak_broker) else {
            return;
        };

        match poll_res {
            Ok(RemotePromptPollResponse::Pending) => {
                if wait_secs == 0 {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                continue;
            }
            Ok(RemotePromptPollResponse::Denied { reason }) => {
                let clean = reason
                    .as_deref()
                    .map(|r| sanitize_agent_display_text(r, 240))
                    .filter(|r| !r.is_empty())
                    .unwrap_or_else(|| format!("Declined by remote owner '{alias}'"));
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, RemotePendingState::Denied(clean));
                return;
            }
            Ok(RemotePromptPollResponse::Expired) => {
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, RemotePendingState::Expired);
                return;
            }
            Ok(RemotePromptPollResponse::Approved { result }) => {
                let final_state = process_remote_approved_payload(
                    &broker,
                    &alias,
                    &caller_key,
                    &caller_label,
                    &kind,
                    result,
                )
                .await;
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, final_state);
                return;
            }
            Err(RemoteClientError::Gone | RemoteClientError::NotFound) => {
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, RemotePendingState::Expired);
                return;
            }
            Err(
                err @ (RemoteClientError::Unauthorized
                | RemoteClientError::Forbidden
                | RemoteClientError::PinMismatch
                | RemoteClientError::TlsError(_)
                | RemoteClientError::DisallowedIp(_)
                | RemoteClientError::MalformedResponse(_)
                | RemoteClientError::ResponseTooLarge
                | RemoteClientError::ProtocolMismatch(_)),
            ) => {
                let detail = format!("Remote user '{alias}' poll failed closed: {err}");
                let code = match err {
                    RemoteClientError::Unauthorized | RemoteClientError::Forbidden => {
                        ErrorCode::Declined
                    }
                    _ => ErrorCode::Unavailable,
                };
                broker
                    .remote_pending()
                    .finish_entry(local_request_id, RemotePendingState::Failed(code, detail));
                return;
            }
            Err(_) => {
                // Transient transport error after 201 Created: NEVER fall back locally; retry
                // briefly until deadline expires.
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        }
    }
}

async fn process_remote_approved_payload(
    broker: &ScopedBroker,
    alias: &str,
    caller_key: &str,
    caller_label: &str,
    kind: &RemotePendingKind,
    payload: RemotePromptApprovedPayload,
) -> RemotePendingState {
    // Re-check `!paused` immediately before committing anything locally (zero fallback!).
    {
        let state = broker.lock_state();
        if state.workspace.paused {
            drop(payload);
            return RemotePendingState::Failed(
                ErrorCode::Paused,
                "Agent access was paused while waiting for remote approval.".to_owned(),
            );
        }
    }

    match (kind, payload) {
        (
            RemotePendingKind::VaultCredential { vault_id, spec },
            RemotePromptApprovedPayload::VaultCredential { values },
        ) => {
            // Accept ONLY requested field keys from Agent VM's OWN stored spec, ignoring extra fields!
            let mut filtered: BTreeMap<String, SecretText> = BTreeMap::new();
            for (k, v) in values {
                if spec.fields.iter().any(|allowed| allowed == &k) {
                    filtered.insert(k, SecretText::new(v.as_str().to_owned()));
                }
            }

            let source_label = format!("{caller_label} (via remote:{alias})");
            match broker
                .commit_vault_credential_spec(
                    *vault_id,
                    spec,
                    filtered,
                    &source_label,
                    "remote_owner_prompt_vault_credential",
                )
                .await
            {
                Ok(OwnerPromptOutcome::VaultCredential {
                    uri,
                    field_uris,
                    group_path,
                    title,
                }) => RemotePendingState::Approved(RemotePendingOutcome::VaultCredential {
                    uri,
                    field_uris,
                    group_path,
                    title,
                }),
                Ok(_) => RemotePendingState::Failed(
                    ErrorCode::InvalidResponse,
                    "Unexpected credential commit outcome.".to_owned(),
                ),
                Err(OwnerPromptError::Paused(msg)) => {
                    RemotePendingState::Failed(ErrorCode::Paused, msg)
                }
                Err(OwnerPromptError::VaultLocked(msg)) => {
                    RemotePendingState::Failed(ErrorCode::Unavailable, msg)
                }
                Err(OwnerPromptError::InvalidRequest(msg)) => {
                    RemotePendingState::Failed(ErrorCode::InvalidResponse, msg)
                }
                Err(err) => RemotePendingState::Failed(ErrorCode::Unavailable, err.to_string()),
            }
        }
        (
            RemotePendingKind::EphemeralSecret { spec },
            RemotePromptApprovedPayload::EphemeralSecret { secret },
        ) => {
            let raw_bytes = if spec.kind == EphemeralKind::Otp {
                let trimmed = secret.as_str().trim();
                if trimmed.is_empty() {
                    drop(secret);
                    return RemotePendingState::Failed(
                        ErrorCode::InvalidResponse,
                        "Remote owner supplied an empty one-time code.".to_owned(),
                    );
                }
                Zeroizing::new(trimmed.as_bytes().to_vec())
            } else {
                if secret.as_str().is_empty() {
                    drop(secret);
                    return RemotePendingState::Failed(
                        ErrorCode::InvalidResponse,
                        "Remote owner supplied an empty ephemeral secret.".to_owned(),
                    );
                }
                Zeroizing::new(secret.as_str().as_bytes().to_vec())
            };
            drop(secret);

            {
                let state = broker.lock_state();
                if state.workspace.paused {
                    drop(raw_bytes);
                    return RemotePendingState::Failed(
                        ErrorCode::Paused,
                        "Agent access was paused while waiting for remote ephemeral secret."
                            .to_owned(),
                    );
                }
            }

            let inserted = match broker.ephemeral_store().insert(
                caller_key,
                spec.kind,
                raw_bytes,
                &spec.allowed_origins,
                spec.consumer_id.clone(),
            ) {
                Ok(ins) => ins,
                Err(err) => {
                    return RemotePendingState::Failed(ErrorCode::InvalidResponse, err.to_string());
                }
            };

            // Redacted audit row (zero secret values).
            {
                let state = broker.lock_state();
                let origins_joined = inserted.allowed_origins.join(", ");
                let eph_id_str = inserted.id.hyphenated().to_string();
                let agent_label = format!("{caller_label} (via remote:{alias})");
                let attr = Attribution::default();
                if let Ok(event_id) = state.activity.begin(BeginActivity {
                    uid: 0,
                    os_sid: None,
                    context: &attr,
                    action: "remote_owner_prompt_ephemeral_secret",
                    destination: Some(&origins_joined),
                    entry: Some(&eph_id_str),
                    vault: Some("ephemeral"),
                    vault_id: None,
                    agent: Some(&agent_label),
                    entry_title: Some(&spec.title),
                    ..Default::default()
                }) {
                    let _ = state.activity.authorize(event_id, "Remote owner prompt");
                    let detail = format!(
                        "Remote user '{alias}' supplied single-use ephemeral {} secret (ttl={}s)",
                        spec.kind, inserted.ttl_secs
                    );
                    let _ = state.activity.finish(
                        event_id,
                        FinishActivity {
                            outcome: "Succeeded",
                            detail: Some(&detail),
                            ..Default::default()
                        },
                    );
                }
            }

            RemotePendingState::Approved(RemotePendingOutcome::EphemeralSecret {
                ephemeral_ref: inserted.ephemeral_ref,
                expires_at: inserted.expires_at,
                allowed_origins: inserted.allowed_origins,
            })
        }
        (
            RemotePendingKind::JitApproval {
                tier,
                targets,
                session_token,
                ..
            },
            RemotePromptApprovedPayload::JitApproval {
                decision,
                session_ttl_secs,
            },
        ) => {
            let clamped_ttl = session_ttl_secs
                .map(|ttl| ttl.clamp(1, MAX_REMOTE_SESSION_TTL_SECS))
                .or(if decision == RemoteJitDecision::AllowSession {
                    Some(DEFAULT_REMOTE_SESSION_TTL_SECS)
                } else {
                    None
                });

            if decision == RemoteJitDecision::AllowSession {
                if let Some(tok) = session_token.as_deref() {
                    let ttl_i64 = clamped_ttl.unwrap_or(DEFAULT_REMOTE_SESSION_TTL_SECS) as i64;
                    let now_unix = now_unix_secs() as i64;
                    let mut rules = broker.lock_rules();
                    for target in targets {
                        if let Err(err) = rules.add_session_grant(
                            tok,
                            target.vault_id,
                            target.entry_id,
                            &target.entry_title,
                            *tier,
                            target.origins.clone(),
                            target.executable_name.clone(),
                            target.consumer_id.clone(),
                            now_unix,
                            ttl_i64,
                        ) {
                            tracing::warn!(
                                alias = %alias,
                                error = %err,
                                "Failed adding remote AllowSession grant to local RuleStore"
                            );
                        }
                    }
                }
            }

            RemotePendingState::Approved(RemotePendingOutcome::JitApproval)
        }
        (_, mismatched) => {
            drop(mismatched);
            RemotePendingState::Failed(
                ErrorCode::InvalidResponse,
                format!("Remote user '{alias}' returned mismatched payload kind."),
            )
        }
    }
}
