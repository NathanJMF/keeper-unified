//! UI-agnostic `WorkspaceService` async trait, DTOs, and deterministic `MockWorkspaceService`.
//!
//! All 8 backend crates remain decoupled from Tauri/WebView2 behind this facade. Plaintext
//! entry passwords are kept strictly in [`Zeroizing<String>`] inside Rust memory and are never
//! serialized onto entry DTOs or IPC responses.

use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use keeper_broker::{
    ConsumerScope, OwnerPromptDto, OwnerPromptError, OwnerPromptOutcome, OwnerPromptSubmission,
    OwnerPromptVaultDto, OwnerPromptsListDto, RemoteOwnerPromptSubmission,
};
use keeper_core::remote::RemotePromptSource;
use parking_lot::RwLock;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::security::{
    require_mouse_decisions, ReviewDecisionInput, ReviewDecisionKind, ReviewKind, ReviewModalGuard,
    ReviewSecurityError, SecretInput, ValidatedReviewDecision, KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
};
use crate::updates::{
    UpdateApplyOutcome, UpdateCheckOutcome, UpdateStatus, DEFAULT_RELEASE_FEED_URL,
    DEFAULT_UPSTREAM_REPO,
};

/// Default token lifespan in days matching Linux `DEFAULT_TOKEN_LIFESPAN_DAYS`.
pub const DEFAULT_TOKEN_LIFESPAN_DAYS: u16 = 3;
/// Minimum allowed token lifespan / retention days.
pub const MIN_DAYS_SETTING: u16 = 1;
/// Maximum allowed token lifespan / retention days.
pub const MAX_DAYS_SETTING: u16 = 365;
/// Auto-clear window for copied passwords in seconds.
pub const PASSWORD_CLIPBOARD_TTL_SECS: u64 = 30;
/// Auto-clear window for copied one-time pairing URIs in seconds.
pub const PAIRING_CLIPBOARD_TTL_SECS: u64 = 60;
/// Length of generated owner prompt passwords (shared 24-char unambiguous CSPRNG spec).
pub const OWNER_GENERATED_PASSWORD_LEN: usize = 24;

/// Generates a 24-character unambiguous CSPRNG password guaranteed to contain at least one
/// uppercase letter, lowercase letter, digit, and symbol, using unbiased rejection sampling
/// backed by [`OsRng`].
pub fn generate_unambiguous_owner_password() -> Zeroizing<String> {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
    const DIGITS: &[u8] = b"23456789";
    const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";
    const ALL: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*-_=+?";

    fn sample_index(bound: usize) -> usize {
        debug_assert!(bound > 0 && bound <= u32::MAX as usize);
        let bound_u32 = bound as u32;
        let zone = (u32::MAX / bound_u32) * bound_u32;
        loop {
            let v = OsRng.next_u32();
            if v < zone {
                return (v % bound_u32) as usize;
            }
        }
    }

    let mut buf = Zeroizing::new(Vec::with_capacity(OWNER_GENERATED_PASSWORD_LEN));
    buf.push(UPPER[sample_index(UPPER.len())]);
    buf.push(LOWER[sample_index(LOWER.len())]);
    buf.push(DIGITS[sample_index(DIGITS.len())]);
    buf.push(SYMBOLS[sample_index(SYMBOLS.len())]);
    while buf.len() < OWNER_GENERATED_PASSWORD_LEN {
        buf.push(ALL[sample_index(ALL.len())]);
    }
    for i in (1..buf.len()).rev() {
        let j = sample_index(i + 1);
        buf.swap(i, j);
    }
    let s = String::from_utf8(buf.to_vec()).expect("ASCII password alphabet is always valid UTF-8");
    Zeroizing::new(s)
}

/// Maps a broker [`OwnerPromptError`] to a [`ServiceError`] preserving human-readable codes.
pub(crate) fn map_owner_prompt_error(err: OwnerPromptError) -> ServiceError {
    match err {
        OwnerPromptError::NotFound(msg) => ServiceError::NotFound(msg),
        OwnerPromptError::Conflict(msg) => ServiceError::Conflict(msg),
        OwnerPromptError::Expired(msg) => ServiceError::Conflict(msg),
        OwnerPromptError::VaultLocked(msg) => ServiceError::Locked(msg),
        OwnerPromptError::Paused(msg) => ServiceError::Paused(msg),
        OwnerPromptError::InvalidRequest(msg) => ServiceError::Validation(msg),
        OwnerPromptError::Internal(msg) => ServiceError::Conflict(msg),
    }
}

/// All 9 token auto-approval danger option keys matching `access_settings.py`.
pub const TOKEN_DANGER_KEYS: [&str; 9] = [
    "auto_approve_tokens",
    "auto_approve_token_changes",
    "auto_approve_token_extensions",
    "auto_approve_extended_lifespans",
    "auto_approve_token_credential_uses",
    "auto_approve_token_rotations",
    "auto_approve_released_entry_restores",
    "auto_approve_expanded_scoped_actions",
    "auto_approve_unscoped_edits",
];

/// Errors returned by [`WorkspaceService`] operations.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ServiceError {
    #[error("{0} not found.")]
    NotFound(String),
    #[error("Desktop or vault is locked: {0}")]
    Locked(String),
    #[error("Agent access is paused: {0}")]
    Paused(String),
    #[error("Validation error: {0}")]
    Validation(String),
    #[error(transparent)]
    Security(#[from] ReviewSecurityError),
    #[error("Conflict: {0}")]
    Conflict(String),
}

/// Summary of a registered KeePass database in the workspace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub database_path: String,
    pub key_file_path: Option<String>,
    pub locked: bool,
    pub has_saved_password: bool,
    pub entry_count: usize,
    pub group_count: usize,
    pub recycle_bin_enabled: bool,
    #[serde(default)]
    pub auto_unlock_on_startup: bool,
    #[serde(default)]
    pub autonomous_sandbox: bool,
    #[serde(default = "default_startup_unlock_status")]
    pub startup_unlock_status: String,
}

fn default_startup_unlock_status() -> String {
    "idle".to_owned()
}

/// Hierarchical group tree node displayed in the Vaults sidebar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    pub id: String,
    pub vault_id: String,
    pub parent_id: Option<String>,
    pub name: String,
    pub path: Vec<String>,
    pub entry_count: usize,
    pub children: Vec<GroupNode>,
}

/// Sortable entry table row (never contains password or TOTP secret material).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryRow {
    pub id: String,
    pub vault_id: String,
    pub group_id: String,
    pub group_path: Vec<String>,
    pub title: String,
    pub username: String,
    pub url: String,
    pub created_at: Option<i64>,
    pub modified_at: Option<i64>,
    pub has_password: bool,
    pub has_totp: bool,
}

/// Summary of a bound credential action on an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialActionSummary {
    pub id: String,
    pub name: String,
    pub kind_label: String,
    pub destination: String,
    pub enabled: bool,
}

/// Detailed entry metadata shown in the Vaults entry detail drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntryDetail {
    pub id: String,
    pub vault_id: String,
    pub group_id: String,
    pub group_path: Vec<String>,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub created_at: Option<i64>,
    pub modified_at: Option<i64>,
    pub has_password: bool,
    pub has_totp: bool,
    pub totp_remaining_seconds: Option<u32>,
    pub custom_attribute_keys: Vec<String>,
    pub attachments: Vec<String>,
    pub actions: Vec<CredentialActionSummary>,
    #[serde(default)]
    pub agent_denied: bool,
    #[serde(default)]
    pub keeper_origins: Vec<String>,
    #[serde(default)]
    pub keeper_tier: Option<String>,
    #[serde(default)]
    pub keeper_env_map: BTreeMap<String, String>,
}

/// Lifecycle state of an access grant token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantStatus {
    Pending,
    Active,
    Disabled,
    Expired,
    Removed,
    Denied,
}

/// Expandable approved scope item belonging to a grant token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeRow {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub vault_locked: bool,
    pub target_kind: String,
    pub target_id: String,
    pub resource_path: Vec<String>,
    pub permissions: Vec<String>,
    pub uses: Vec<String>,
    pub origins: Vec<String>,
    pub edits: Vec<String>,
    pub credential_changed: bool,
}

/// Agent access grant or pending request row in the Access view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantRow {
    pub id: String,
    pub status: GrantStatus,
    pub display_status: String,
    pub identity: String,
    pub project: String,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub requested_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub lifespan_label: String,
    pub expiring_soon: bool,
    pub credential_changed: bool,
    pub workflow_name: Option<String>,
    pub can_extend: bool,
    pub pending_review_id: Option<String>,
    pub pending_review_kind: Option<ReviewKind>,
    pub scopes: Vec<ScopeRow>,
}

/// Audit activity row (grouped via `group_key` and `group_title`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityRow {
    pub id: i64,
    pub group_key: String,
    pub group_title: String,
    pub requested_at: i64,
    pub decided_at: Option<i64>,
    pub completed_at: Option<i64>,
    pub action: String,
    pub outcome: String,
    pub outcome_tone: String,
    pub identity: Option<String>,
    pub project: Option<String>,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub chat_id: Option<String>,
    pub vault_id: Option<String>,
    pub vault_name: Option<String>,
    pub group_id: Option<String>,
    pub group_name: Option<String>,
    pub entry_id: Option<String>,
    pub entry_title: Option<String>,
    pub destination: Option<String>,
    pub decision: Option<String>,
    pub detail: Option<String>,
    pub note: Option<String>,
    pub token_id: Option<String>,
    pub scope: Option<String>,
    pub http_status: Option<u16>,
    pub workflow_step: Option<String>,
    pub edit_request_id: Option<String>,
    #[serde(default)]
    pub security_alert: Option<String>,
    #[serde(default)]
    pub autonomous: bool,
}

/// Multi-field filter for querying audit activity rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityFilter {
    pub vault: Option<String>,
    pub group: Option<String>,
    pub key: Option<String>,
    pub identity: Option<String>,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub action: Option<String>,
    pub outcome: Option<String>,
}

/// Candidate match for a requested vault entry/group inside a review modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewCandidateDto {
    pub id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub path: Vec<String>,
    pub username: Option<String>,
    pub url: Option<String>,
}

/// Permission description line shown inside a review resource card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewPermissionDetailDto {
    pub title: String,
    pub detail: Option<String>,
}

/// Requested entry or group card rendered in Access / Permission Change review modals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewResourceDto {
    pub id: String,
    pub label: String,
    pub target_kind: String,
    pub selected_candidate_id: Option<String>,
    pub candidates: Vec<ReviewCandidateDto>,
    pub permissions: Vec<ReviewPermissionDetailDto>,
    pub requires_owner_review_notice: bool,
}

/// Permission diff summary for `PermissionChange` reviews.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDiffDto {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
    pub unchanged: Vec<String>,
}

/// Summary details for token lifespan extension review requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtensionSummaryDto {
    pub current_lifespan: String,
    pub requested_days: u16,
    pub new_expiration: String,
}

/// Before/after diff field for edit review modals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditFieldDiffDto {
    pub field_label: String,
    pub current_value: Option<String>,
    pub proposed_value: String,
}

/// Summary details for one-time edit review modals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EditSummaryDto {
    pub operation_label: String,
    pub vault_name: String,
    pub target_path: Vec<String>,
    pub destination_path: Option<Vec<String>>,
    pub requires_owner_password: bool,
    pub password_generated: bool,
    pub fields: Vec<EditFieldDiffDto>,
}

/// Summary details for one-time HTTPS/SSH/Console/Guest usage approval modals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageSummaryDto {
    pub action: String,
    pub destination: String,
    pub scope: Vec<String>,
    pub caption: String,
    pub trusts_certificate: bool,
    pub write_once: bool,
    pub ssh_operation: bool,
    pub reuse_minutes: Option<u16>,
    pub expires_in_seconds: u64,
}

/// Complete payload needed to render the mouse-only Review Modal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingReviewItem {
    pub request_id: String,
    pub grant_id: Option<String>,
    pub kind: ReviewKind,
    pub title: String,
    pub subtitle: Option<String>,
    pub identity: String,
    pub project: String,
    pub model: Option<String>,
    pub chat: Option<String>,
    pub note: Option<String>,
    pub requested_at: i64,
    pub expires_at_ms: Option<i64>,
    pub approve_label: String,
    pub agent_paused: bool,
    pub can_resume: bool,
    pub locked_vaults: Vec<String>,
    pub resources: Vec<ReviewResourceDto>,
    pub diff: Option<PermissionDiffDto>,
    pub extension_summary: Option<ExtensionSummaryDto>,
    pub edit_summary: Option<EditSummaryDto>,
    pub usage_summary: Option<UsageSummaryDto>,
    pub technical_details: Vec<(String, String)>,
}

/// Metadata describing an individual auto-approval toggle option.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToggleOptionMeta {
    pub key: String,
    pub label: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub available: bool,
}

/// Agent integration setup card displayed in Settings -> Connect an Agent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentClientSnippetDto {
    pub id: String,
    pub key: String,
    pub label: String,
    pub skill_path: String,
    pub mcp_path: Option<String>,
    pub installed: bool,
    pub configured: bool,
    pub skill_installed: bool,
    pub mcp_configured: bool,
}

/// Outcome returned after installing or verifying a client's Keeper skill and MCP integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientIntegrationInstallResult {
    pub client_id: String,
    pub configured: bool,
    pub skill_installed: bool,
    pub mcp_configured: bool,
    pub message: String,
}

/// Complete Settings DTO mirroring `access.json`, `desktop-notifications.json`, and client setup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessSettingsDto {
    pub request_popups: bool,
    pub agent_paused: bool,
    pub review_usage: bool,
    pub review_actions: Vec<String>,
    pub review_results: bool,
    pub auto_approve_guest_actions: Vec<String>,
    pub auto_approve_scoped_actions: Vec<String>,
    pub token_auto_approval_acknowledged: bool,
    pub auto_approve_tokens: bool,
    pub auto_approve_token_changes: bool,
    pub auto_approve_token_extensions: bool,
    pub auto_approve_extended_lifespans: bool,
    pub auto_approve_token_credential_uses: bool,
    pub auto_approve_token_rotations: bool,
    pub auto_approve_released_entry_restores: bool,
    pub auto_approve_expanded_scoped_actions: bool,
    pub auto_approve_unscoped_edits: bool,
    #[serde(default)]
    pub auto_approve_tier2: bool,
    #[serde(default)]
    pub auto_lock_idle_minutes: Option<u32>,
    #[serde(default)]
    pub lock_on_sleep: bool,
    #[serde(default = "default_true_bool")]
    pub allow_owner_prompts: bool,
    #[serde(default = "default_true_bool")]
    pub autofill_totp: bool,
    pub token_lifespan_days: u16,
    pub retention_days: u16,
    pub start_on_startup: bool,
    pub start_unlocked: bool,
    pub unlock_on_desktop_unlock: bool,
    pub resume_on_desktop_unlock: bool,
    pub action_options: Vec<ToggleOptionMeta>,
    pub guest_options: Vec<ToggleOptionMeta>,
    pub scoped_options: Vec<ToggleOptionMeta>,
    pub token_danger_options: Vec<ToggleOptionMeta>,
    pub skill_path: String,
    pub mcp_command: String,
    pub mcp_json_snippet: String,
    pub codex_toml_snippet: String,
    pub vscode_mcp_json_snippet: String,
    pub agent_clients: Vec<AgentClientSnippetDto>,
}

/// Partial update payload for [`WorkspaceService::update_settings`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsUpdateDto {
    pub request_popups: Option<bool>,
    pub review_usage: Option<bool>,
    pub toggle_review_action: Option<(String, bool)>,
    pub toggle_guest_action: Option<(String, bool)>,
    pub toggle_scoped_action: Option<(String, bool)>,
    pub token_auto_approval_acknowledged: Option<bool>,
    pub toggle_token_danger: Option<(String, bool)>,
    #[serde(default)]
    pub auto_approve_tier2: Option<bool>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_optional_nullable_u32"
    )]
    pub auto_lock_idle_minutes: Option<Option<u32>>,
    #[serde(default)]
    pub lock_on_sleep: Option<bool>,
    #[serde(default)]
    pub allow_owner_prompts: Option<bool>,
    #[serde(default)]
    pub autofill_totp: Option<bool>,
    pub token_lifespan_days: Option<u16>,
    pub retention_days: Option<u16>,
    pub start_on_startup: Option<bool>,
    pub start_unlocked: Option<bool>,
    pub unlock_on_desktop_unlock: Option<bool>,
    pub resume_on_desktop_unlock: Option<bool>,
}

/// Live workspace and tray status summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentStatusDto {
    pub agent_paused: bool,
    pub broker_enabled: bool,
    pub desktop_locked: bool,
    #[serde(default = "default_session_lock_state")]
    pub session_lock_state: String,
    #[serde(default)]
    pub session_lock_unavailable: bool,
    #[serde(default)]
    pub idle_auto_lock_minutes: Option<u32>,
    pub auto_approve_enabled: bool,
    pub pending_count: usize,
    #[serde(default)]
    pub next_pending_count: usize,
    #[serde(default)]
    pub security_alert_count: usize,
    pub active_token_count: usize,
    pub unlocked_vault_count: usize,
    pub total_vault_count: usize,
    pub clipboard_clear_in_secs: Option<u64>,
    pub notice: Option<String>,
    pub tray_tooltip: String,
}

fn default_true_bool() -> bool {
    true
}

fn deserialize_optional_nullable_u32<'de, D>(
    deserializer: D,
) -> Result<Option<Option<u32>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<u32>::deserialize(deserializer).map(Some)
}

fn default_session_lock_state() -> String {
    "unlocked".to_owned()
}

/// Non-secret summary of a per-VM Remote Receiver pairing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePairingSummaryDto {
    pub id: String,
    pub label: String,
    pub created_at: String,
}

/// Non-secret status of the local Remote User Prompt Receiver.
///
/// SECURITY: Never includes plaintext tokens or pairing URIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteReceiverStatusDto {
    pub enabled: bool,
    pub running: bool,
    pub paused: bool,
    pub owner_label: String,
    pub bind_addr: String,
    pub advertise_host: String,
    pub port: u16,
    pub allow_loopback: bool,
    pub cert_sha256: String,
    pub pairings: Vec<RemotePairingSummaryDto>,
    pub last_error: Option<String>,
}

/// One-time receipt returned when creating a new per-VM Remote Receiver pairing.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreatedRemotePairingDto {
    pub pairing: RemotePairingSummaryDto,
    pub pairing_uri: String,
}

impl Drop for CreatedRemotePairingDto {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.pairing_uri);
    }
}

impl std::fmt::Debug for CreatedRemotePairingDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreatedRemotePairingDto")
            .field("pairing", &self.pairing)
            .field("pairing_uri", &"[REDACTED]")
            .finish()
    }
}

/// Input payload for updating and starting/stopping the local Remote User Prompt Receiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateRemoteReceiverInput {
    pub enabled: bool,
    pub owner_label: String,
    pub bind_addr: String,
    #[serde(default)]
    pub advertise_host: Option<String>,
    #[serde(default)]
    pub allow_loopback: Option<bool>,
}

/// Non-secret summary of a paired Remote User (sender side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedRemoteUserDto {
    pub alias: String,
    pub display_name: String,
    pub endpoint_url: String,
    pub cert_sha256: String,
    pub is_default: bool,
    pub allow_loopback: bool,
    pub created_at: String,
}

/// Input payload for pairing a new Remote User via `pairing_uri` or manual fields.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddPairedRemoteUserInput {
    #[serde(default)]
    pub pairing_uri: Option<String>,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub endpoint_url: Option<String>,
    #[serde(default)]
    pub cert_sha256: Option<String>,
    #[serde(default)]
    pub token: Option<String>,
    #[serde(default)]
    pub set_default: Option<bool>,
    #[serde(default)]
    pub allow_loopback: Option<bool>,
}

impl Drop for AddPairedRemoteUserInput {
    fn drop(&mut self) {
        if let Some(ref mut uri) = self.pairing_uri {
            zeroize::Zeroize::zeroize(uri);
        }
        if let Some(ref mut tok) = self.token {
            zeroize::Zeroize::zeroize(tok);
        }
    }
}

impl std::fmt::Debug for AddPairedRemoteUserInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AddPairedRemoteUserInput")
            .field(
                "pairing_uri",
                &self.pairing_uri.as_ref().map(|_| "[REDACTED]"),
            )
            .field("alias", &self.alias)
            .field("display_name", &self.display_name)
            .field("endpoint_url", &self.endpoint_url)
            .field("cert_sha256", &self.cert_sha256)
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("set_default", &self.set_default)
            .field("allow_loopback", &self.allow_loopback)
            .finish()
    }
}

/// Connectivity test result returned by `test_remote_user`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteUserTestResultDto {
    pub alias: String,
    pub reachable: bool,
    pub latency_ms: Option<u64>,
    pub owner_label: Option<String>,
    pub pairing_label: Option<String>,
    pub remote_version: Option<String>,
    pub transport: Option<String>,
    pub error: Option<String>,
}

/// Owner decision applied to a pending Keeper Next JIT approval card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NextApprovalDecisionChoice {
    AllowOnce,
    AllowSession,
    #[serde(alias = "always_allow")]
    AlwaysAllowRule,
    Deny,
}

/// Public DTO describing a pending Keeper Next JIT approval Decision Card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextPendingApprovalDto {
    pub request_id: String,
    pub tier: String,
    pub tier_group: String,
    pub tier_label: String,
    pub summary: String,
    pub rule_preview: String,
    pub can_always_allow: bool,
    #[serde(default)]
    pub always_allow_blocked_reason: Option<String>,
    pub vault_id: String,
    pub entry_id: String,
    pub entry_title: String,
    pub origins: Vec<String>,
    #[serde(default)]
    pub executable_name: Option<String>,
    #[serde(default)]
    pub consumer_id: Option<String>,
    pub status: String,
    pub expires_at_unix: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_source: Option<RemotePromptSource>,
    #[serde(default)]
    pub remote_return_mode: bool,
}

/// IPC payload submitted by the owner when deciding a Keeper Next JIT approval card.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextApprovalDecisionInput {
    pub request_id: String,
    pub decision: NextApprovalDecisionChoice,
    #[serde(default)]
    pub session_token: Option<String>,
    #[serde(default)]
    pub session_ttl_secs: Option<i64>,
    #[serde(default)]
    pub interaction_type: Option<String>,
    #[serde(default)]
    pub settle_elapsed_ms: Option<i64>,
    #[serde(default)]
    pub is_trusted: Option<bool>,
}

/// Outcome returned after deciding a pending Keeper Next JIT approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextApprovalDecisionOutcome {
    pub request_id: String,
    pub decision: NextApprovalDecisionChoice,
    pub decided: bool,
    pub status: AgentStatusDto,
    pub message: String,
}

/// Public DTO describing a persisted `"Always allow"` rule in `rules.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedRuleDto {
    pub id: String,
    pub vault_uuid: String,
    pub entry_uuid: String,
    pub entry_title: String,
    pub tier: String,
    pub tier_group: String,
    pub tier_label: String,
    pub origins: Vec<String>,
    #[serde(default)]
    pub executable_name: Option<String>,
    #[serde(default)]
    pub consumer_id: Option<String>,
    pub created_at: i64,
    pub enabled: bool,
    pub summary: String,
}

/// Non-secret metadata summary of a paired Tier 3 consumer (safe for UI listing).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairedConsumerDto {
    pub consumer_id: String,
    pub allowed_exe_path: String,
    pub created_at: i64,
    #[serde(default)]
    pub scope: ConsumerScope,
}

/// One-time pairing receipt returning a freshly minted `consumer_secret` once to the owner UI.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairConsumerResponseDto {
    pub consumer_id: String,
    pub consumer_secret: String,
    pub allowed_exe_path: String,
    pub created_at: i64,
    #[serde(default)]
    pub scope: ConsumerScope,
}

impl Drop for PairConsumerResponseDto {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.consumer_secret);
    }
}

impl std::fmt::Debug for PairConsumerResponseDto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairConsumerResponseDto")
            .field("consumer_id", &self.consumer_id)
            .field("consumer_secret", &"[REDACTED]")
            .field("allowed_exe_path", &self.allowed_exe_path)
            .field("created_at", &self.created_at)
            .field("scope", &self.scope)
            .finish()
    }
}

/// Accessible trusted UI interaction provenance submitted with sensitive owner actions
/// (Autonomous Sandbox Mode enable, consumer pairing, consumer revocation).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedUiInteractionDto {
    #[serde(default)]
    pub interaction_type: Option<String>,
    #[serde(default)]
    pub settle_elapsed_ms: Option<i64>,
    #[serde(default)]
    pub is_trusted: Option<bool>,
}

fn validate_trusted_interaction_fields(
    is_trusted: Option<bool>,
    interaction_type: Option<&str>,
    settle_elapsed_ms: Option<i64>,
    server_elapsed_ms: Option<i64>,
    allow_pointer_alias: bool,
) -> Result<(), ServiceError> {
    if is_trusted != Some(true) {
        return Err(ServiceError::Security(ReviewSecurityError::UntrustedEvent));
    }
    let kind = interaction_type
        .map(|k| k.trim().to_ascii_lowercase())
        .unwrap_or_default();
    match kind.as_str() {
        "mouse" => Ok(()),
        "pointer" if allow_pointer_alias => Ok(()),
        "keyboard" => {
            let client_elapsed = settle_elapsed_ms.unwrap_or(0);
            if client_elapsed < KEYBOARD_CONFIRM_SETTLE_DELAY_MS {
                return Err(ServiceError::Security(
                    ReviewSecurityError::SettleDelayNotElapsed {
                        elapsed_ms: client_elapsed,
                        required_ms: KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
                    },
                ));
            }
            if let Some(server_elapsed) = server_elapsed_ms {
                if server_elapsed < KEYBOARD_CONFIRM_SETTLE_DELAY_MS {
                    return Err(ServiceError::Security(
                        ReviewSecurityError::SettleDelayNotElapsed {
                            elapsed_ms: server_elapsed,
                            required_ms: KEYBOARD_CONFIRM_SETTLE_DELAY_MS,
                        },
                    ));
                }
            }
            Ok(())
        }
        "" => Err(ServiceError::Security(
            ReviewSecurityError::NonPointerOrigin("empty".to_owned()),
        )),
        other => Err(ServiceError::Security(
            ReviewSecurityError::NonPointerOrigin(other.to_owned()),
        )),
    }
}

/// Validates accessible interaction provenance for sensitive UI actions (Autonomous Sandbox
/// enable, consumer pairing, consumer revocation).
///
/// Fails closed unless `interaction` is present with `is_trusted == Some(true)` and either a
/// trusted pointer/mouse click or a keyboard submission with `settle_elapsed_ms >= 750`.
pub fn validate_trusted_ui_interaction(
    interaction: Option<&TrustedUiInteractionDto>,
) -> Result<(), ServiceError> {
    let Some(dto) = interaction else {
        return Err(ServiceError::Security(ReviewSecurityError::UntrustedEvent));
    };
    validate_trusted_interaction_fields(
        dto.is_trusted,
        dto.interaction_type.as_deref(),
        dto.settle_elapsed_ms,
        None,
        true,
    )
}

/// Validates accessible interaction provenance for a Next JIT Decision Card submission.
///
/// Fails closed unless `input.is_trusted == Some(true)` and `interaction_type` is explicitly
/// `"mouse"` or `"keyboard"`.
pub fn validate_next_decision_interaction(
    input: &NextApprovalDecisionInput,
) -> Result<(), ServiceError> {
    validate_next_decision_interaction_with_server_elapsed(input, None)
}

/// Validates accessible interaction provenance for a Next JIT Decision Card submission,
/// also enforcing the 750ms keyboard focus-settle delay against a Rust-side elapsed timestamp
/// when provided so a spoofed client `settle_elapsed_ms` cannot bypass the guard.
pub fn validate_next_decision_interaction_with_server_elapsed(
    input: &NextApprovalDecisionInput,
    server_elapsed_ms: Option<i64>,
) -> Result<(), ServiceError> {
    validate_trusted_interaction_fields(
        input.is_trusted,
        input.interaction_type.as_deref(),
        input.settle_elapsed_ms,
        server_elapsed_ms,
        false,
    )
}

/// Safe receipt returned after copying a password or TOTP code natively in Rust.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipboardCopyReceipt {
    pub vault_id: String,
    pub entry_id: String,
    pub kind: String,
    pub ttl_seconds: u64,
    pub message: String,
}

/// Owner request to create a new KeePass entry inside an unlocked vault.
#[derive(Debug, Clone, Deserialize)]
pub struct CreateEntryInput {
    pub vault_id: String,
    pub group_id: String,
    pub title: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub password: Option<SecretInput>,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default)]
    pub agent_denied: Option<bool>,
    #[serde(default)]
    pub keeper_origins: Option<Vec<String>>,
    #[serde(default)]
    pub keeper_tier: Option<String>,
    #[serde(default)]
    pub keeper_env_map: Option<BTreeMap<String, String>>,
}

/// Owner request to update an existing KeePass entry inside an unlocked vault.
#[derive(Debug, Clone, Deserialize)]
pub struct UpdateEntryInput {
    pub vault_id: String,
    pub entry_id: String,
    #[serde(default)]
    pub group_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub password: Option<SecretInput>,
    #[serde(default)]
    pub generate_password: bool,
    #[serde(default)]
    pub agent_denied: Option<bool>,
    #[serde(default)]
    pub keeper_origins: Option<Vec<String>>,
    #[serde(default)]
    pub keeper_tier: Option<String>,
    #[serde(default)]
    pub keeper_env_map: Option<BTreeMap<String, String>>,
}

/// Owner request to move or copy a KeePass entry from one unlocked vault to another.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MoveEntryToVaultInput {
    pub source_vault_id: String,
    pub entry_id: String,
    pub target_vault_id: String,
    #[serde(default)]
    pub target_group_id: Option<String>,
    #[serde(default)]
    pub copy_only: bool,
    #[serde(default)]
    pub interaction: Option<TrustedUiInteractionDto>,
}

/// Result returned after [`WorkspaceService::move_entry_to_vault`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveEntryOutcome {
    pub entry: EntryDetail,
    pub source_vault_id: String,
    pub target_vault_id: String,
    pub copied: bool,
    pub source_deleted: bool,
    pub message: String,
}

/// Owner request to create a new KeePass group (folder) inside an unlocked vault.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateGroupInput {
    pub vault_id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub name: String,
}

/// Result returned after [`WorkspaceService::submit_review_decision`] succeeds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewDecisionOutcome {
    pub validated: ValidatedReviewDecision,
    pub status: AgentStatusDto,
    pub message: String,
}

/// UI-agnostic async facade bridging Rust backend crates to Tauri v2 IPC and tests.
#[async_trait]
pub trait WorkspaceService: Send + Sync {
    async fn get_status(&self) -> Result<AgentStatusDto, ServiceError>;
    async fn list_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError>;
    async fn list_groups(&self, vault_id: &str) -> Result<Vec<GroupNode>, ServiceError>;
    async fn list_entries(
        &self,
        vault_id: &str,
        group_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<EntryRow>, ServiceError>;
    async fn get_entry_detail(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<EntryDetail, ServiceError>;
    async fn copy_entry_password(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError>;
    async fn copy_entry_totp(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError>;
    async fn copy_protected_secret(
        &self,
        secret: SecretInput,
    ) -> Result<ClipboardCopyReceipt, ServiceError>;
    async fn unlock_vault(
        &self,
        vault_id: &str,
        password: Option<String>,
        remember: bool,
    ) -> Result<VaultSummary, ServiceError>;
    async fn lock_vault(&self, vault_id: &str) -> Result<VaultSummary, ServiceError>;
    async fn forget_saved_password(&self, vault_id: &str) -> Result<VaultSummary, ServiceError>;
    async fn set_vault_auto_unlock(
        &self,
        vault_id: &str,
        enabled: bool,
    ) -> Result<VaultSummary, ServiceError>;
    async fn set_vault_autonomous_mode(
        &self,
        vault_id: &str,
        enabled: bool,
        password: Option<String>,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<VaultSummary, ServiceError>;
    async fn pair_consumer(
        &self,
        vault_id: &str,
        password: String,
        consumer_id: &str,
        allowed_exe_path: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<PairConsumerResponseDto, ServiceError>;
    async fn list_consumers(&self) -> Result<Vec<PairedConsumerDto>, ServiceError>;
    async fn revoke_consumer(
        &self,
        consumer_id: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<bool, ServiceError>;
    async fn lock_all_vaults(&self) -> Result<(), ServiceError>;
    async fn unlock_all_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError>;
    async fn add_vault(
        &self,
        name: Option<String>,
        database_path: String,
        key_file_path: Option<String>,
    ) -> Result<VaultSummary, ServiceError>;
    async fn remove_vault(&self, vault_id: &str) -> Result<(), ServiceError>;
    async fn create_entry(&self, input: CreateEntryInput) -> Result<EntryDetail, ServiceError>;
    async fn update_entry(&self, input: UpdateEntryInput) -> Result<EntryDetail, ServiceError>;
    async fn delete_entry(&self, vault_id: &str, entry_id: &str) -> Result<(), ServiceError>;
    async fn move_entry_to_vault(
        &self,
        input: MoveEntryToVaultInput,
    ) -> Result<MoveEntryOutcome, ServiceError>;
    async fn create_group(&self, input: CreateGroupInput) -> Result<GroupNode, ServiceError>;
    async fn delete_group(&self, vault_id: &str, group_id: &str) -> Result<(), ServiceError>;
    async fn check_for_updates(&self) -> Result<UpdateCheckOutcome, ServiceError>;
    async fn apply_update(
        &self,
        download_url: String,
        expected_sha256: Option<String>,
    ) -> Result<UpdateApplyOutcome, ServiceError>;
    async fn set_agent_paused(&self, paused: bool) -> Result<AgentStatusDto, ServiceError>;
    async fn list_grants(&self, query: Option<&str>) -> Result<Vec<GrantRow>, ServiceError>;
    async fn extend_grant(
        &self,
        grant_id: &str,
        days: Option<u16>,
    ) -> Result<GrantRow, ServiceError>;
    async fn set_grant_status(
        &self,
        grant_id: &str,
        status: GrantStatus,
    ) -> Result<GrantRow, ServiceError>;
    async fn reapprove_grant_credentials(&self, grant_id: &str) -> Result<GrantRow, ServiceError>;
    async fn list_activity(
        &self,
        filter: &ActivityFilter,
    ) -> Result<Vec<ActivityRow>, ServiceError>;
    async fn list_pending_reviews(&self) -> Result<Vec<PendingReviewItem>, ServiceError>;
    async fn list_pending_next_approvals(
        &self,
    ) -> Result<Vec<NextPendingApprovalDto>, ServiceError>;
    async fn decide_next_approval(
        &self,
        input: NextApprovalDecisionInput,
    ) -> Result<NextApprovalDecisionOutcome, ServiceError>;
    async fn list_pending_owner_prompts(&self) -> Result<OwnerPromptsListDto, ServiceError>;
    async fn submit_owner_prompt(
        &self,
        prompt_id: Uuid,
        submission: OwnerPromptSubmission,
    ) -> Result<OwnerPromptOutcome, ServiceError>;
    async fn submit_remote_owner_prompt(
        &self,
        prompt_id: Uuid,
        submission: RemoteOwnerPromptSubmission,
    ) -> Result<(), ServiceError>;
    async fn deny_owner_prompt(
        &self,
        prompt_id: Uuid,
        reason: Option<String>,
    ) -> Result<(), ServiceError>;
    async fn generate_owner_password(&self) -> Result<Zeroizing<String>, ServiceError> {
        Ok(generate_unambiguous_owner_password())
    }
    async fn get_remote_receiver_status(&self) -> Result<RemoteReceiverStatusDto, ServiceError>;
    async fn update_remote_receiver(
        &self,
        input: UpdateRemoteReceiverInput,
    ) -> Result<RemoteReceiverStatusDto, ServiceError>;
    async fn create_remote_receiver_pairing(
        &self,
        label: &str,
    ) -> Result<CreatedRemotePairingDto, ServiceError>;
    async fn copy_pairing_uri_protected(&self, uri: SecretInput) -> Result<(), ServiceError>;
    async fn revoke_remote_receiver_pairing(
        &self,
        id: &str,
    ) -> Result<RemoteReceiverStatusDto, ServiceError>;
    async fn list_remote_users(&self) -> Result<Vec<PairedRemoteUserDto>, ServiceError>;
    async fn add_remote_user(
        &self,
        input: AddPairedRemoteUserInput,
    ) -> Result<PairedRemoteUserDto, ServiceError>;
    async fn remove_remote_user(&self, alias: &str) -> Result<(), ServiceError>;
    async fn set_default_remote_user(&self, alias: Option<&str>) -> Result<(), ServiceError>;
    async fn test_remote_user(&self, alias: &str) -> Result<RemoteUserTestResultDto, ServiceError>;
    async fn list_saved_rules(&self) -> Result<Vec<SavedRuleDto>, ServiceError>;
    async fn set_saved_rule_enabled(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> Result<SavedRuleDto, ServiceError>;
    async fn revoke_saved_rule(&self, rule_id: &str) -> Result<bool, ServiceError>;
    async fn list_security_alerts(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<ActivityRow>, ServiceError>;
    async fn set_auto_approve_tier2(
        &self,
        enabled: bool,
    ) -> Result<AccessSettingsDto, ServiceError>;
    async fn open_review_modal(&self, request_id: &str) -> Result<PendingReviewItem, ServiceError>;
    async fn submit_review_decision(
        &self,
        input: ReviewDecisionInput,
    ) -> Result<ReviewDecisionOutcome, ServiceError>;
    async fn close_review_modal(&self) -> Result<(), ServiceError>;
    async fn get_settings(&self) -> Result<AccessSettingsDto, ServiceError>;
    async fn update_settings(
        &self,
        patch: SettingsUpdateDto,
    ) -> Result<AccessSettingsDto, ServiceError>;
    async fn install_client_integration(
        &self,
        client_id: &str,
    ) -> Result<ClientIntegrationInstallResult, ServiceError>;
    async fn set_desktop_locked(&self, locked: bool) -> Result<AgentStatusDto, ServiceError>;
    fn has_active_review_modal(&self) -> bool {
        false
    }
    fn request_popups_enabled(&self) -> bool {
        true
    }
    /// Monotonic revision bumped whenever vaults, grants, edits, or activity mutate in the broker.
    fn state_revision(&self) -> u64 {
        0
    }
    /// Optional watch channel that notifies immediately when broker/workspace state changes.
    fn subscribe_state_changes(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        None
    }
}

#[derive(Clone)]
struct MockEntrySecret {
    detail: EntryDetail,
    password: Zeroizing<String>,
    totp_code: Option<Zeroizing<String>>,
}

struct MockVaultData {
    summary: VaultSummary,
    groups: Vec<RawMockGroup>,
    entries: Vec<MockEntrySecret>,
}

#[derive(Clone)]
struct RawMockGroup {
    id: String,
    parent_id: Option<String>,
    name: String,
    path: Vec<String>,
}

#[derive(Default)]
struct MockClipboardBuffer {
    value: Option<Zeroizing<String>>,
    expires_at_epoch: Option<i64>,
}

impl MockClipboardBuffer {
    fn set(&mut self, secret: Zeroizing<String>, now_epoch: i64) {
        self.value = Some(secret);
        self.expires_at_epoch = Some(now_epoch + PASSWORD_CLIPBOARD_TTL_SECS as i64);
    }

    fn clear(&mut self) {
        self.value = None;
        self.expires_at_epoch = None;
    }

    fn remaining_secs(&mut self, now_epoch: i64) -> Option<u64> {
        match self.expires_at_epoch {
            Some(exp) if exp > now_epoch => Some((exp - now_epoch) as u64),
            Some(_) => {
                self.clear();
                None
            }
            None => None,
        }
    }
}

struct MockState {
    desktop_locked: bool,
    broker_enabled: bool,
    manual_paused: bool,
    notice: Option<String>,
    vaults: BTreeMap<String, MockVaultData>,
    grants: Vec<GrantRow>,
    pending_reviews: Vec<PendingReviewItem>,
    next_pending_approvals: Vec<NextPendingApprovalDto>,
    owner_prompts: Vec<OwnerPromptDto>,
    saved_rules: Vec<SavedRuleDto>,
    consumers: Vec<PairedConsumerDto>,
    activity: Vec<ActivityRow>,
    settings: AccessSettingsDto,
    modal_guard: ReviewModalGuard,
    clipboard: MockClipboardBuffer,
    next_activity_id: i64,
}

/// In-memory stateful [`WorkspaceService`] implementation for UI preview and automated tests.
pub struct MockWorkspaceService {
    state: RwLock<MockState>,
}

impl Default for MockWorkspaceService {
    fn default() -> Self {
        Self::new()
    }
}

impl MockWorkspaceService {
    /// Construct a pre-populated mock workspace matching Linux Keeper's UI layout and states.
    pub fn new() -> Self {
        let now_secs = current_epoch_secs();
        let vaults = build_mock_vaults(now_secs);
        let grants = build_mock_grants(now_secs);
        let pending_reviews = build_mock_reviews(now_secs);
        let next_pending_approvals = build_mock_next_approvals(now_secs);
        let saved_rules = build_mock_saved_rules(now_secs);
        let activity = build_mock_activity(now_secs);
        let settings = build_default_settings();

        Self {
            state: RwLock::new(MockState {
                desktop_locked: false,
                broker_enabled: true,
                manual_paused: settings.agent_paused,
                notice: None,
                vaults,
                grants,
                pending_reviews,
                next_pending_approvals,
                owner_prompts: Vec::new(),
                saved_rules,
                consumers: Vec::new(),
                activity,
                settings,
                modal_guard: ReviewModalGuard::new(),
                clipboard: MockClipboardBuffer::default(),
                next_activity_id: 200,
            }),
        }
    }

    /// Inspect whether a secret is currently cached in the mock secure clipboard buffer (test helper).
    pub fn has_clipboard_secret(&self) -> bool {
        self.state.read().clipboard.value.is_some()
    }
}

pub(crate) fn current_epoch_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_764_346_000)
}

pub(crate) fn current_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(1_764_346_000_000)
}

pub(crate) fn format_lifespan(expires_at: Option<i64>, now_secs: i64) -> (String, bool) {
    let Some(exp) = expires_at else {
        return ("—".to_string(), false);
    };
    let rem = exp - now_secs;
    if rem <= 0 {
        return ("0m".to_string(), false);
    }
    let expiring_soon = rem < 43_200;
    if rem < 60 {
        return ("<1m".to_string(), expiring_soon);
    }
    let minutes = (rem as f64 / 60.0).round().max(1.0) as i64;
    if minutes < 60 {
        return (format!("{minutes}m"), expiring_soon);
    }
    let hours = minutes / 60;
    let rem_min = minutes % 60;
    if hours < 24 {
        let label = if rem_min > 0 {
            format!("{hours}h {rem_min}m")
        } else {
            format!("{hours}h")
        };
        return (label, expiring_soon);
    }
    let days = hours / 24;
    let rem_hr = hours % 24;
    let label = if rem_hr > 0 {
        format!("{days}d {rem_hr}h")
    } else {
        format!("{days}d")
    };
    (label, expiring_soon)
}

fn build_group_tree(
    vault_id: &str,
    groups: &[RawMockGroup],
    entries: &[MockEntrySecret],
) -> Vec<GroupNode> {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for entry in entries {
        *counts.entry(entry.detail.group_id.as_str()).or_insert(0) += 1;
    }

    fn build_children(
        vault_id: &str,
        parent: Option<&str>,
        groups: &[RawMockGroup],
        counts: &HashMap<&str, usize>,
    ) -> Vec<GroupNode> {
        groups
            .iter()
            .filter(|g| g.parent_id.as_deref() == parent)
            .map(|g| GroupNode {
                id: g.id.clone(),
                vault_id: vault_id.to_string(),
                parent_id: g.parent_id.clone(),
                name: g.name.clone(),
                path: g.path.clone(),
                entry_count: *counts.get(g.id.as_str()).unwrap_or(&0),
                children: build_children(vault_id, Some(&g.id), groups, counts),
            })
            .collect()
    }

    build_children(vault_id, None, groups, &counts)
}

fn compute_status(state: &mut MockState, now_secs: i64) -> AgentStatusDto {
    let next_pending_count = state.next_pending_approvals.len();
    let pending_count = state.pending_reviews.len() + next_pending_count;
    let security_alert_count = state
        .activity
        .iter()
        .filter(|a| a.security_alert.is_some())
        .count();
    let active_token_count = state
        .grants
        .iter()
        .filter(|g| g.status == GrantStatus::Active)
        .count();
    let unlocked_vault_count = state.vaults.values().filter(|v| !v.summary.locked).count();
    let total_vault_count = state.vaults.len();
    let clipboard_clear_in_secs = state.clipboard.remaining_secs(now_secs);
    let paused = state.settings.agent_paused;
    let base_desc = if paused {
        "Agent access paused"
    } else {
        "Agent access active"
    };
    let tray_tooltip = if pending_count > 0 {
        format!("Keeper — {base_desc} · {pending_count} pending")
    } else {
        format!("Keeper — {base_desc}")
    };

    AgentStatusDto {
        agent_paused: paused,
        broker_enabled: state.broker_enabled,
        desktop_locked: state.desktop_locked,
        session_lock_state: if state.desktop_locked {
            "locked".to_owned()
        } else {
            "unlocked".to_owned()
        },
        session_lock_unavailable: false,
        idle_auto_lock_minutes: None,
        auto_approve_enabled: !state.settings.review_usage,
        pending_count,
        next_pending_count,
        security_alert_count,
        active_token_count,
        unlocked_vault_count,
        total_vault_count,
        clipboard_clear_in_secs,
        notice: state.notice.clone(),
        tray_tooltip,
    }
}

pub(crate) fn sync_option_metadata(settings: &mut AccessSettingsDto) {
    let master = !settings.review_usage;
    let action_defs: [(&str, &str, Option<&str>); 17] = [
        ("list_vaults", "Vaults - List", None),
        ("create_group", "Groups - Create", None),
        ("list_entries", "Groups and Entries - Read", None),
        ("rename_group", "Groups - Update Name", None),
        ("move_group", "Groups - Move", None),
        (
            "recycle_group",
            "Groups - Delete (Move to Recycle Bin)",
            None,
        ),
        ("create_entry", "Entries - Create", None),
        ("update_entry", "Entries - Update", None),
        ("move_entry", "Entries - Move", None),
        (
            "recycle_entry",
            "Entries - Delete (Move to Recycle Bin)",
            None,
        ),
        ("use_https", "Passwords - HTTPS Requests", None),
        ("use_local_command", "Passwords - Local Commands", None),
        (
            "use_networked_command",
            "Passwords - Networked Commands",
            None,
        ),
        ("use_browser", "Passwords - Browser Sign-ins", None),
        ("use_ssh", "Passwords - SSH Commands", None),
        ("use_ssh_sftp", "Passwords - SSH File Transfers", None),
        ("replace_password", "Passwords - Replace", None),
    ];

    let mut action_options: Vec<ToggleOptionMeta> = action_defs
        .into_iter()
        .map(|(key, label, desc)| ToggleOptionMeta {
            key: key.to_string(),
            label: label.to_string(),
            description: desc.map(str::to_string),
            enabled: !settings.review_actions.iter().any(|k| k == key),
            available: master,
        })
        .collect();

    action_options.push(ToggleOptionMeta {
        key: "read_results".to_string(),
        label: "Results - Read".to_string(),
        description: Some(
            "Trust the approved endpoint and requested fields when releasing results.".to_string(),
        ),
        enabled: !settings.review_results,
        available: master,
    });
    settings.action_options = action_options;

    let guest_defs = [
        (
            "console_open",
            "Guest Consoles - Open and Reconnect",
            "Allow an agent to reuse a connection you approved for a limited time.",
        ),
        (
            "guest_run",
            "Guest Commands - Run",
            "Allow another command at an endpoint you approved for a limited time.",
        ),
    ];
    settings.guest_options = guest_defs
        .into_iter()
        .map(|(key, label, desc)| ToggleOptionMeta {
            key: key.to_string(),
            label: label.to_string(),
            description: Some(desc.to_string()),
            enabled: settings.auto_approve_guest_actions.iter().any(|k| k == key),
            available: master,
        })
        .collect();

    let https_auto = master && !settings.review_actions.iter().any(|k| k == "use_https");
    let ssh_auto = master
        && (!settings.review_actions.iter().any(|k| k == "use_ssh")
            || !settings.review_actions.iter().any(|k| k == "use_ssh_sftp"));
    let results_auto = master && !settings.review_results;

    let scoped_defs = [
        (
            "tls_first_pin",
            "TLS Certificates - First Use",
            "Accept the agent's first fingerprint for an approved destination when the server presents it.",
            https_auto,
        ),
        (
            "tls_cert_repin",
            "TLS Certificates - Accept Changed Fingerprint",
            "Replace a previously trusted fingerprint when an approved destination presents a new certificate.",
            https_auto,
        ),
        (
            "ssh_first_pin",
            "SSH Host Keys - First Use",
            "Accept the first verified SSH host key fingerprint for an approved destination.",
            ssh_auto,
        ),
        (
            "ssh_key_repin",
            "SSH Host Keys - Accept Changed Key",
            "Replace a previously trusted SSH host key when an approved host presents a new key.",
            ssh_auto,
        ),
        (
            "ssh_reuse",
            "SSH Connections - Reuse Window",
            "Allow reusing an approved SSH destination within the requested window without prompting on each command.",
            master,
        ),
        (
            "https_write_once",
            "HTTPS - One-Time Writes",
            "Allow writes already covered by the token's HTTPS permission.",
            https_auto && results_auto,
        ),
        (
            "workflow",
            "Workflows - Run",
            "Allow exact workflows whose steps and pinned destination are already covered.",
            https_auto && results_auto,
        ),
        (
            "guest_first_use",
            "Guest Connections - First Use",
            "Start a scoped guest command or console at a trusted endpoint when its switch is on.",
            https_auto && results_auto,
        ),
        (
            "provision_account",
            "Accounts - Provision",
            "Send a scoped account credential in an approved admin write to a trusted HTTPS destination.",
            https_auto && results_auto,
        ),
    ];
    settings.scoped_options = scoped_defs
        .into_iter()
        .map(|(key, label, desc, available)| ToggleOptionMeta {
            key: key.to_string(),
            label: label.to_string(),
            description: Some(desc.to_string()),
            enabled: settings
                .auto_approve_scoped_actions
                .iter()
                .any(|k| k == key),
            available,
        })
        .collect();

    let token_ready = master && settings.token_auto_approval_acknowledged;
    let danger_defs = [
        (
            "auto_approve_tokens",
            "Access Tokens - Create",
            settings.auto_approve_tokens,
        ),
        (
            "auto_approve_token_changes",
            "Access Tokens - Update Permissions",
            settings.auto_approve_token_changes,
        ),
        (
            "auto_approve_token_extensions",
            "Access Tokens - Extend Life Span",
            settings.auto_approve_token_extensions,
        ),
        (
            "auto_approve_extended_lifespans",
            "Access Tokens - Extensions Beyond Default Life Span",
            settings.auto_approve_extended_lifespans,
        ),
        (
            "auto_approve_token_credential_uses",
            "Access Tokens - Credential Uses",
            settings.auto_approve_token_credential_uses,
        ),
        (
            "auto_approve_token_rotations",
            "Access Tokens - Re-Approve Rotated Passwords",
            settings.auto_approve_token_rotations,
        ),
        (
            "auto_approve_released_entry_restores",
            "Access Tokens - Restore Released Entries",
            settings.auto_approve_released_entry_restores,
        ),
        (
            "auto_approve_expanded_scoped_actions",
            "Access Tokens - Expand Scoped Actions",
            settings.auto_approve_expanded_scoped_actions,
        ),
        (
            "auto_approve_unscoped_edits",
            "Vault Edits - Outside Token Permissions",
            settings.auto_approve_unscoped_edits,
        ),
    ];
    settings.token_danger_options = danger_defs
        .into_iter()
        .map(|(key, label, enabled)| ToggleOptionMeta {
            key: key.to_string(),
            label: label.to_string(),
            description: None,
            enabled,
            available: token_ready,
        })
        .collect();
}

#[async_trait]
impl WorkspaceService for MockWorkspaceService {
    async fn get_status(&self) -> Result<AgentStatusDto, ServiceError> {
        let mut guard = self.state.write();
        Ok(compute_status(&mut guard, current_epoch_secs()))
    }

    async fn list_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        let guard = self.state.read();
        Ok(guard.vaults.values().map(|v| v.summary.clone()).collect())
    }

    async fn list_groups(&self, vault_id: &str) -> Result<Vec<GroupNode>, ServiceError> {
        let guard = self.state.read();
        let vault = guard
            .vaults
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if vault.summary.locked {
            return Ok(Vec::new());
        }
        Ok(build_group_tree(vault_id, &vault.groups, &vault.entries))
    }

    async fn list_entries(
        &self,
        vault_id: &str,
        group_id: Option<&str>,
        query: Option<&str>,
    ) -> Result<Vec<EntryRow>, ServiceError> {
        let guard = self.state.read();
        let vault = guard
            .vaults
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if vault.summary.locked {
            return Ok(Vec::new());
        }
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        let rows = vault
            .entries
            .iter()
            .filter(|e| match group_id {
                Some(gid) if !gid.is_empty() => e.detail.group_id == gid,
                _ => true,
            })
            .filter(|e| {
                if needle.is_empty() {
                    return true;
                }
                let folder = e.detail.group_path.join(" / ");
                e.detail.title.to_ascii_lowercase().contains(&needle)
                    || e.detail.username.to_ascii_lowercase().contains(&needle)
                    || e.detail.url.to_ascii_lowercase().contains(&needle)
                    || folder.to_ascii_lowercase().contains(&needle)
            })
            .map(|e| EntryRow {
                id: e.detail.id.clone(),
                vault_id: e.detail.vault_id.clone(),
                group_id: e.detail.group_id.clone(),
                group_path: e.detail.group_path.clone(),
                title: e.detail.title.clone(),
                username: e.detail.username.clone(),
                url: e.detail.url.clone(),
                created_at: e.detail.created_at,
                modified_at: e.detail.modified_at,
                has_password: e.detail.has_password,
                has_totp: e.detail.has_totp,
            })
            .collect();
        Ok(rows)
    }

    async fn get_entry_detail(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<EntryDetail, ServiceError> {
        let guard = self.state.read();
        let vault = guard
            .vaults
            .get(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        vault
            .entries
            .iter()
            .find(|e| e.detail.id == entry_id)
            .map(|e| e.detail.clone())
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {entry_id}")))
    }

    async fn copy_entry_password(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let secret = {
            let vault = guard
                .vaults
                .get(vault_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            if vault.summary.locked {
                return Err(ServiceError::Locked(vault.summary.name.clone()));
            }
            let entry = vault
                .entries
                .iter()
                .find(|e| e.detail.id == entry_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Entry {entry_id}")))?;
            if entry.password.is_empty() {
                return Err(ServiceError::Validation(
                    "This entry has no password.".to_string(),
                ));
            }
            entry.password.clone()
        };
        guard.clipboard.set(secret, current_epoch_secs());
        guard.notice = Some(
            "Password copied to secure clipboard (excluded from Windows Clipboard History)."
                .to_string(),
        );
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_string(),
            entry_id: entry_id.to_string(),
            kind: "password".to_string(),
            ttl_seconds: PASSWORD_CLIPBOARD_TTL_SECS,
            message: format!("Password copied. Auto-clears in {PASSWORD_CLIPBOARD_TTL_SECS}s."),
        })
    }

    async fn copy_entry_totp(
        &self,
        vault_id: &str,
        entry_id: &str,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let totp = {
            let vault = guard
                .vaults
                .get(vault_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
            if vault.summary.locked {
                return Err(ServiceError::Locked(vault.summary.name.clone()));
            }
            let entry = vault
                .entries
                .iter()
                .find(|e| e.detail.id == entry_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Entry {entry_id}")))?;
            entry.totp_code.clone().ok_or_else(|| {
                ServiceError::Validation("This entry has no TOTP configured.".into())
            })?
        };
        guard.clipboard.set(totp, current_epoch_secs());
        guard.notice = Some("TOTP code copied to secure clipboard.".to_string());
        Ok(ClipboardCopyReceipt {
            vault_id: vault_id.to_string(),
            entry_id: entry_id.to_string(),
            kind: "totp".to_string(),
            ttl_seconds: PASSWORD_CLIPBOARD_TTL_SECS,
            message: format!("TOTP code copied. Auto-clears in {PASSWORD_CLIPBOARD_TTL_SECS}s."),
        })
    }

    async fn copy_protected_secret(
        &self,
        secret: SecretInput,
    ) -> Result<ClipboardCopyReceipt, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        if secret.as_str().is_empty() {
            return Err(ServiceError::Validation(
                "Secret cannot be empty.".to_string(),
            ));
        }
        guard.clipboard.set(
            Zeroizing::new(secret.as_str().to_owned()),
            current_epoch_secs(),
        );
        drop(secret);
        guard.notice = Some(
            "Secret copied to secure clipboard (excluded from Windows Clipboard History)."
                .to_string(),
        );
        Ok(ClipboardCopyReceipt {
            vault_id: String::new(),
            entry_id: String::new(),
            kind: "protected_secret".to_string(),
            ttl_seconds: PASSWORD_CLIPBOARD_TTL_SECS,
            message: format!("Secret copied. Auto-clears in {PASSWORD_CLIPBOARD_TTL_SECS}s."),
        })
    }

    async fn unlock_vault(
        &self,
        vault_id: &str,
        password: Option<String>,
        remember: bool,
    ) -> Result<VaultSummary, ServiceError> {
        let mut password = password.map(Zeroizing::new);
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if !vault.summary.has_saved_password {
            let pwd = password.take().ok_or_else(|| {
                ServiceError::Validation("Enter the vault password to unlock.".to_string())
            })?;
            if pwd.trim().is_empty() {
                return Err(ServiceError::Validation(
                    "Enter the vault password to unlock.".to_string(),
                ));
            }
        }
        if remember {
            vault.summary.has_saved_password = true;
        }
        vault.summary.locked = false;
        let summary = vault.summary.clone();
        for grant in &mut guard.grants {
            for scope in &mut grant.scopes {
                if scope.vault_id == vault_id {
                    scope.vault_locked = false;
                }
            }
        }
        guard.notice = None;
        Ok(summary)
    }

    async fn lock_vault(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let mut guard = self.state.write();
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        vault.summary.locked = true;
        let summary = vault.summary.clone();
        for grant in &mut guard.grants {
            for scope in &mut grant.scopes {
                if scope.vault_id == vault_id {
                    scope.vault_locked = true;
                }
            }
        }
        guard.clipboard.clear();
        Ok(summary)
    }

    async fn forget_saved_password(&self, vault_id: &str) -> Result<VaultSummary, ServiceError> {
        let mut guard = self.state.write();
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        vault.summary.has_saved_password = false;
        if vault.summary.key_file_path.is_none() {
            vault.summary.auto_unlock_on_startup = false;
        }
        Ok(vault.summary.clone())
    }

    async fn set_vault_auto_unlock(
        &self,
        vault_id: &str,
        enabled: bool,
    ) -> Result<VaultSummary, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        vault.summary.auto_unlock_on_startup = enabled;
        if !enabled && vault.summary.startup_unlock_status == "retrying" {
            vault.summary.startup_unlock_status = "idle".to_owned();
        }
        Ok(vault.summary.clone())
    }

    async fn set_vault_autonomous_mode(
        &self,
        vault_id: &str,
        enabled: bool,
        password: Option<String>,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<VaultSummary, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        if enabled {
            validate_trusted_ui_interaction(interaction.as_ref())?;
            let pw = password.as_deref().unwrap_or("").trim();
            if pw.is_empty() {
                return Err(ServiceError::Validation(
                    "Enter the vault master password to enable Autonomous Sandbox Mode.".into(),
                ));
            }
        }
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        vault.summary.autonomous_sandbox = enabled;
        Ok(vault.summary.clone())
    }

    async fn pair_consumer(
        &self,
        vault_id: &str,
        password: String,
        consumer_id: &str,
        allowed_exe_path: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<PairConsumerResponseDto, ServiceError> {
        let pw = Zeroizing::new(password);
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        validate_trusted_ui_interaction(interaction.as_ref())?;
        if !guard.vaults.contains_key(vault_id) {
            return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
        }
        if pw.trim().is_empty() {
            return Err(ServiceError::Validation(
                "Enter the vault master password to pair a consumer.".into(),
            ));
        }
        let cid = consumer_id.trim();
        let exe = allowed_exe_path.trim();
        if cid.is_empty() {
            return Err(ServiceError::Validation("Consumer ID is required.".into()));
        }
        if exe.is_empty() {
            return Err(ServiceError::Validation(
                "Allowed executable path is required.".into(),
            ));
        }
        let created_at = current_epoch_secs();
        guard.consumers.retain(|c| c.consumer_id != cid);
        guard.consumers.push(PairedConsumerDto {
            consumer_id: cid.to_owned(),
            allowed_exe_path: exe.to_owned(),
            created_at,
            scope: ConsumerScope::AllVaults,
        });
        let secret = format!("mock_consumer_secret_{}", uuid::Uuid::new_v4().simple());
        Ok(PairConsumerResponseDto {
            consumer_id: cid.to_owned(),
            consumer_secret: secret,
            allowed_exe_path: exe.to_owned(),
            created_at,
            scope: ConsumerScope::AllVaults,
        })
    }

    async fn list_consumers(&self) -> Result<Vec<PairedConsumerDto>, ServiceError> {
        let guard = self.state.read();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        Ok(guard.consumers.clone())
    }

    async fn revoke_consumer(
        &self,
        consumer_id: &str,
        interaction: Option<TrustedUiInteractionDto>,
    ) -> Result<bool, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        validate_trusted_ui_interaction(interaction.as_ref())?;
        let before = guard.consumers.len();
        guard
            .consumers
            .retain(|c| c.consumer_id != consumer_id.trim());
        Ok(guard.consumers.len() != before)
    }

    async fn lock_all_vaults(&self) -> Result<(), ServiceError> {
        let mut guard = self.state.write();
        for vault in guard.vaults.values_mut() {
            vault.summary.locked = true;
        }
        for grant in &mut guard.grants {
            for scope in &mut grant.scopes {
                scope.vault_locked = true;
            }
        }
        guard.clipboard.clear();
        guard.settings.agent_paused = true;
        Ok(())
    }

    async fn unlock_all_vaults(&self) -> Result<Vec<VaultSummary>, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let mut unlocked = Vec::new();
        for vault in guard.vaults.values_mut() {
            if vault.summary.has_saved_password {
                vault.summary.locked = false;
            }
            unlocked.push(vault.summary.clone());
        }
        let locked_ids: std::collections::HashSet<String> = unlocked
            .iter()
            .filter(|v| v.locked)
            .map(|v| v.id.clone())
            .collect();
        for grant in &mut guard.grants {
            for scope in &mut grant.scopes {
                scope.vault_locked = locked_ids.contains(&scope.vault_id);
            }
        }
        Ok(unlocked)
    }

    async fn add_vault(
        &self,
        name: Option<String>,
        database_path: String,
        key_file_path: Option<String>,
    ) -> Result<VaultSummary, ServiceError> {
        let db = database_path.trim().to_owned();
        if db.is_empty() {
            return Err(ServiceError::Validation(
                "Choose a KeePass database file (.kdbx).".into(),
            ));
        }
        let key_file = key_file_path
            .map(|k| k.trim().to_owned())
            .filter(|k| !k.is_empty());

        let mut guard = self.state.write();
        if guard
            .vaults
            .values()
            .any(|v| v.summary.database_path.eq_ignore_ascii_case(&db))
        {
            return Err(ServiceError::Conflict(
                "This KeePass database is already registered.".into(),
            ));
        }

        let display_name = name
            .map(|n| n.trim().to_owned())
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| {
                std::path::Path::new(&db)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .filter(|s| !s.is_empty())
                    .unwrap_or("Vault")
                    .to_owned()
            });
        let id = uuid::Uuid::new_v4().to_string();
        let summary = VaultSummary {
            id: id.clone(),
            name: display_name,
            database_path: db,
            key_file_path: key_file,
            locked: true,
            has_saved_password: false,
            entry_count: 0,
            group_count: 0,
            recycle_bin_enabled: false,
            auto_unlock_on_startup: false,
            autonomous_sandbox: false,
            startup_unlock_status: "idle".to_owned(),
        };
        guard.vaults.insert(
            id,
            MockVaultData {
                summary: summary.clone(),
                groups: Vec::new(),
                entries: Vec::new(),
            },
        );
        guard.notice = None;
        Ok(summary)
    }

    async fn remove_vault(&self, vault_id: &str) -> Result<(), ServiceError> {
        let mut guard = self.state.write();
        if guard.vaults.remove(vault_id).is_none() {
            return Err(ServiceError::NotFound(format!("Vault {vault_id}")));
        }
        guard.clipboard.clear();
        guard.notice = None;
        Ok(())
    }

    async fn set_agent_paused(&self, paused: bool) -> Result<AgentStatusDto, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked && !paused {
            return Err(ServiceError::Locked(
                "Cannot resume agent access while desktop is locked.".into(),
            ));
        }
        guard.manual_paused = paused;
        guard.settings.agent_paused = paused;
        for item in &mut guard.pending_reviews {
            item.agent_paused = paused;
        }
        Ok(compute_status(&mut guard, current_epoch_secs()))
    }

    async fn list_grants(&self, query: Option<&str>) -> Result<Vec<GrantRow>, ServiceError> {
        let guard = self.state.read();
        let needle = query.unwrap_or("").trim().to_ascii_lowercase();
        if needle.is_empty() {
            return Ok(guard.grants.clone());
        }
        Ok(guard
            .grants
            .iter()
            .filter(|g| {
                let scope_text = g
                    .scopes
                    .iter()
                    .map(|s| format!("{} {}", s.resource_path.join(" "), s.permissions.join(" ")))
                    .collect::<Vec<_>>()
                    .join(" ");
                [
                    g.identity.as_str(),
                    g.project.as_str(),
                    g.model.as_deref().unwrap_or(""),
                    g.chat.as_deref().unwrap_or(""),
                    g.display_status.as_str(),
                    scope_text.as_str(),
                ]
                .iter()
                .any(|part| part.to_ascii_lowercase().contains(&needle))
            })
            .cloned()
            .collect())
    }

    async fn extend_grant(
        &self,
        grant_id: &str,
        days: Option<u16>,
    ) -> Result<GrantRow, ServiceError> {
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let default_days = guard.settings.token_lifespan_days;
        let extend_days = days.unwrap_or(default_days);
        if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&extend_days) {
            return Err(ServiceError::Validation(format!(
                "Choose a token lifespan between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
            )));
        }
        let target_exp = now_secs + i64::from(extend_days) * 86_400;
        let updated = {
            let grant = guard
                .grants
                .iter_mut()
                .find(|g| g.id == grant_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Grant {grant_id}")))?;
            if !matches!(grant.status, GrantStatus::Active | GrantStatus::Disabled) {
                return Err(ServiceError::Conflict(
                    "Only active or disabled tokens can be extended.".to_string(),
                ));
            }
            let next_exp = grant.expires_at.unwrap_or(now_secs).max(target_exp);
            grant.expires_at = Some(next_exp);
            let (label, expiring_soon) = format_lifespan(grant.expires_at, now_secs);
            grant.lifespan_label = label;
            grant.expiring_soon = expiring_soon;
            grant.clone()
        };
        let next_id = guard.next_activity_id;
        guard.next_activity_id += 1;
        guard.activity.insert(
            0,
            ActivityRow {
                id: next_id,
                group_key: format!("token:{}", updated.id),
                group_title: "Access token".to_string(),
                requested_at: now_secs,
                decided_at: Some(now_secs),
                completed_at: Some(now_secs),
                action: "Extend token".to_string(),
                outcome: "Approved".to_string(),
                outcome_tone: "success".to_string(),
                identity: Some(updated.identity.clone()),
                project: Some(updated.project.clone()),
                model: updated.model.clone(),
                chat: updated.chat.clone(),
                chat_id: None,
                vault_id: None,
                vault_name: None,
                group_id: None,
                group_name: None,
                entry_id: None,
                entry_title: None,
                destination: None,
                decision: Some(format!("Owner extended lifespan by {extend_days}d")),
                detail: None,
                note: None,
                token_id: Some(updated.id.clone()),
                scope: None,
                http_status: None,
                workflow_step: None,
                edit_request_id: None,
                security_alert: None,
                autonomous: false,
            },
        );
        Ok(updated)
    }

    async fn set_grant_status(
        &self,
        grant_id: &str,
        status: GrantStatus,
    ) -> Result<GrantRow, ServiceError> {
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let updated = {
            let grant = guard
                .grants
                .iter_mut()
                .find(|g| g.id == grant_id)
                .ok_or_else(|| ServiceError::NotFound(format!("Grant {grant_id}")))?;
            grant.status = status;
            grant.can_extend = matches!(status, GrantStatus::Active | GrantStatus::Disabled);
            grant.display_status = match status {
                GrantStatus::Active => {
                    if grant.credential_changed {
                        "Credential Changed".to_string()
                    } else if grant.workflow_name.is_some() {
                        "Workflow Only".to_string()
                    } else {
                        "Active".to_string()
                    }
                }
                GrantStatus::Disabled => "Disabled".to_string(),
                GrantStatus::Removed => "Removed".to_string(),
                GrantStatus::Denied => "Denied".to_string(),
                GrantStatus::Expired => "Expired".to_string(),
                GrantStatus::Pending => "Pending".to_string(),
            };
            grant.clone()
        };
        let action = match status {
            GrantStatus::Disabled => "Disable token",
            GrantStatus::Active => "Re-enable token",
            GrantStatus::Removed => "Remove token",
            _ => "Update token",
        };
        let next_id = guard.next_activity_id;
        guard.next_activity_id += 1;
        guard.activity.insert(
            0,
            ActivityRow {
                id: next_id,
                group_key: format!("token:{}", updated.id),
                group_title: "Access token".to_string(),
                requested_at: now_secs,
                decided_at: Some(now_secs),
                completed_at: Some(now_secs),
                action: action.to_string(),
                outcome: if status == GrantStatus::Removed {
                    "Removed".to_string()
                } else if status == GrantStatus::Disabled {
                    "Disabled".to_string()
                } else {
                    "Active".to_string()
                },
                outcome_tone: if status == GrantStatus::Active {
                    "success".to_string()
                } else {
                    "muted".to_string()
                },
                identity: Some(updated.identity.clone()),
                project: Some(updated.project.clone()),
                model: updated.model.clone(),
                chat: updated.chat.clone(),
                chat_id: None,
                vault_id: None,
                vault_name: None,
                group_id: None,
                group_name: None,
                entry_id: None,
                entry_title: None,
                destination: None,
                decision: Some("Owner action".to_string()),
                detail: None,
                note: None,
                token_id: Some(updated.id.clone()),
                scope: None,
                http_status: None,
                workflow_step: None,
                edit_request_id: None,
                security_alert: None,
                autonomous: false,
            },
        );
        if status == GrantStatus::Removed {
            guard.grants.retain(|g| g.id != grant_id);
        }
        Ok(updated)
    }

    async fn reapprove_grant_credentials(&self, grant_id: &str) -> Result<GrantRow, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let grant = guard
            .grants
            .iter_mut()
            .find(|g| g.id == grant_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Grant {grant_id}")))?;
        grant.credential_changed = false;
        for scope in &mut grant.scopes {
            scope.credential_changed = false;
        }
        if grant.status == GrantStatus::Active {
            grant.display_status = "Active".to_string();
        }
        Ok(grant.clone())
    }

    async fn list_activity(
        &self,
        filter: &ActivityFilter,
    ) -> Result<Vec<ActivityRow>, ServiceError> {
        let guard = self.state.read();
        let match_field = |needle: &Option<String>, candidates: &[Option<&str>]| -> bool {
            let Some(q) = needle.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return true;
            };
            let q = q.to_ascii_lowercase();
            candidates
                .iter()
                .flatten()
                .any(|val| val.to_ascii_lowercase().contains(&q))
        };

        Ok(guard
            .activity
            .iter()
            .filter(|row| {
                match_field(
                    &filter.vault,
                    &[row.vault_name.as_deref(), row.vault_id.as_deref()],
                ) && match_field(
                    &filter.group,
                    &[row.group_name.as_deref(), row.group_id.as_deref()],
                ) && match_field(
                    &filter.key,
                    &[row.entry_title.as_deref(), row.entry_id.as_deref()],
                ) && match_field(&filter.identity, &[row.identity.as_deref()])
                    && match_field(&filter.model, &[row.model.as_deref()])
                    && match_field(&filter.chat, &[row.chat.as_deref()])
                    && match_field(
                        &filter.action,
                        &[
                            Some(row.action.as_str()),
                            row.destination.as_deref(),
                            row.note.as_deref(),
                        ],
                    )
                    && match_field(
                        &filter.outcome,
                        &[Some(row.outcome.as_str()), row.detail.as_deref()],
                    )
            })
            .cloned()
            .collect())
    }

    async fn list_pending_reviews(&self) -> Result<Vec<PendingReviewItem>, ServiceError> {
        let guard = self.state.read();
        Ok(guard.pending_reviews.clone())
    }

    async fn list_pending_next_approvals(
        &self,
    ) -> Result<Vec<NextPendingApprovalDto>, ServiceError> {
        Ok(self.state.read().next_pending_approvals.clone())
    }

    async fn decide_next_approval(
        &self,
        input: NextApprovalDecisionInput,
    ) -> Result<NextApprovalDecisionOutcome, ServiceError> {
        validate_next_decision_interaction(&input)?;
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let pos = guard
            .next_pending_approvals
            .iter()
            .position(|item| item.request_id == input.request_id)
            .ok_or_else(|| {
                ServiceError::NotFound(format!("Pending approval {}", input.request_id))
            })?;
        let item = guard.next_pending_approvals[pos].clone();
        if input.decision == NextApprovalDecisionChoice::AlwaysAllowRule && !item.can_always_allow {
            return Err(ServiceError::Validation(
                item.always_allow_blocked_reason.unwrap_or_else(|| {
                    "'Always allow' rule is prohibited for this request.".to_owned()
                }),
            ));
        }
        guard.next_pending_approvals.remove(pos);

        if input.decision == NextApprovalDecisionChoice::AlwaysAllowRule {
            guard.saved_rules.push(SavedRuleDto {
                id: uuid::Uuid::new_v4().to_string(),
                vault_uuid: item.vault_id.clone(),
                entry_uuid: item.entry_id.clone(),
                entry_title: item.entry_title.clone(),
                tier: item.tier.clone(),
                tier_group: item.tier_group.clone(),
                tier_label: item.tier_label.clone(),
                origins: item.origins.clone(),
                executable_name: item.executable_name.clone(),
                consumer_id: item.consumer_id.clone(),
                created_at: now_secs,
                enabled: true,
                summary: item.rule_preview.clone(),
            });
        }

        let status = compute_status(&mut guard, now_secs);
        let message = match input.decision {
            NextApprovalDecisionChoice::AllowOnce => {
                format!("Approved once for '{}'.", item.entry_title)
            }
            NextApprovalDecisionChoice::AllowSession => {
                format!("Approved for current session for '{}'.", item.entry_title)
            }
            NextApprovalDecisionChoice::AlwaysAllowRule => {
                format!("Saved rule and approved '{}'.", item.entry_title)
            }
            NextApprovalDecisionChoice::Deny => {
                format!("Denied access to '{}'.", item.entry_title)
            }
        };
        Ok(NextApprovalDecisionOutcome {
            request_id: input.request_id,
            decision: input.decision,
            decided: true,
            status,
            message,
        })
    }

    async fn list_saved_rules(&self) -> Result<Vec<SavedRuleDto>, ServiceError> {
        Ok(self.state.read().saved_rules.clone())
    }

    async fn set_saved_rule_enabled(
        &self,
        rule_id: &str,
        enabled: bool,
    ) -> Result<SavedRuleDto, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let rule = guard
            .saved_rules
            .iter_mut()
            .find(|r| r.id == rule_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Saved rule {rule_id}")))?;
        rule.enabled = enabled;
        Ok(rule.clone())
    }

    async fn revoke_saved_rule(&self, rule_id: &str) -> Result<bool, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let before = guard.saved_rules.len();
        guard.saved_rules.retain(|r| r.id != rule_id);
        Ok(guard.saved_rules.len() != before)
    }

    async fn list_security_alerts(
        &self,
        limit: Option<usize>,
    ) -> Result<Vec<ActivityRow>, ServiceError> {
        let guard = self.state.read();
        let mut rows: Vec<ActivityRow> = guard
            .activity
            .iter()
            .filter(|a| a.security_alert.is_some())
            .cloned()
            .collect();
        if let Some(max) = limit {
            rows.truncate(max);
        }
        Ok(rows)
    }

    async fn set_auto_approve_tier2(
        &self,
        enabled: bool,
    ) -> Result<AccessSettingsDto, ServiceError> {
        self.update_settings(SettingsUpdateDto {
            auto_approve_tier2: Some(enabled),
            ..SettingsUpdateDto::default()
        })
        .await
    }

    async fn open_review_modal(&self, request_id: &str) -> Result<PendingReviewItem, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let item = guard
            .pending_reviews
            .iter()
            .find(|r| r.request_id == request_id)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Pending review {request_id}")))?;
        guard.modal_guard.open_modal(
            &item.request_id,
            item.kind,
            current_epoch_ms(),
            item.expires_at_ms,
        )?;
        Ok(item)
    }

    async fn submit_review_decision(
        &self,
        input: ReviewDecisionInput,
    ) -> Result<ReviewDecisionOutcome, ServiceError> {
        let now_ms = current_epoch_ms();
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        let validated = require_mouse_decisions(&mut guard.modal_guard, &input, now_ms)?;

        let idx = guard
            .pending_reviews
            .iter()
            .position(|r| r.request_id == validated.request_id)
            .ok_or_else(|| {
                ServiceError::NotFound(format!("Pending review {}", validated.request_id))
            })?;
        let item = guard.pending_reviews.remove(idx);

        if validated.decision == ReviewDecisionKind::ResumeAndApprove {
            if !item.can_resume {
                return Err(ServiceError::Paused(
                    "Broker is unavailable to resume agent access.".into(),
                ));
            }
            guard.manual_paused = false;
            guard.settings.agent_paused = false;
            for other in &mut guard.pending_reviews {
                other.agent_paused = false;
            }
        }

        let approved = matches!(
            validated.decision,
            ReviewDecisionKind::Approve | ReviewDecisionKind::ResumeAndApprove
        );

        let default_lifespan_days = guard.settings.token_lifespan_days;
        if let Some(grant_id) = item.grant_id.as_deref() {
            if let Some(grant) = guard.grants.iter_mut().find(|g| g.id == grant_id) {
                match item.kind {
                    ReviewKind::AccessRequest => {
                        if approved {
                            grant.status = GrantStatus::Active;
                            grant.display_status = "Active".to_string();
                            grant.can_extend = true;
                            grant.pending_review_id = None;
                            grant.pending_review_kind = None;
                            let exp = now_secs + i64::from(default_lifespan_days) * 86_400;
                            grant.expires_at = Some(exp);
                            let (label, expiring_soon) = format_lifespan(Some(exp), now_secs);
                            grant.lifespan_label = label;
                            grant.expiring_soon = expiring_soon;
                        } else {
                            grant.status = GrantStatus::Denied;
                            grant.display_status = "Denied".to_string();
                            grant.can_extend = false;
                            grant.pending_review_id = None;
                            grant.pending_review_kind = None;
                        }
                    }
                    ReviewKind::PermissionChange | ReviewKind::ExtensionRequest => {
                        grant.pending_review_id = None;
                        grant.pending_review_kind = None;
                        if grant.status == GrantStatus::Active {
                            grant.display_status = "Active".to_string();
                        }
                    }
                    ReviewKind::EditRequest | ReviewKind::UsageApproval => {}
                }
            }
        }

        let next_id = guard.next_activity_id;
        guard.next_activity_id += 1;
        guard.activity.insert(
            0,
            ActivityRow {
                id: next_id,
                group_key: item
                    .grant_id
                    .as_ref()
                    .map(|g| format!("token:{g}"))
                    .unwrap_or_else(|| format!("event:{next_id}")),
                group_title: match item.kind {
                    ReviewKind::AccessRequest | ReviewKind::PermissionChange => {
                        "Access token".to_string()
                    }
                    ReviewKind::ExtensionRequest => "Extend token".to_string(),
                    ReviewKind::EditRequest => "Edit request".to_string(),
                    ReviewKind::UsageApproval => item.title.clone(),
                },
                requested_at: item.requested_at,
                decided_at: Some(now_secs),
                completed_at: Some(now_secs),
                action: match item.kind {
                    ReviewKind::AccessRequest => {
                        if approved {
                            "Approve token".to_string()
                        } else {
                            "Deny token".to_string()
                        }
                    }
                    ReviewKind::PermissionChange => {
                        if approved {
                            "Approve token permissions".to_string()
                        } else {
                            "Deny token permissions".to_string()
                        }
                    }
                    ReviewKind::ExtensionRequest => {
                        if approved {
                            "Extend token".to_string()
                        } else {
                            "Deny token extension".to_string()
                        }
                    }
                    ReviewKind::EditRequest => {
                        if approved {
                            "Apply edit".to_string()
                        } else {
                            "Deny edit".to_string()
                        }
                    }
                    ReviewKind::UsageApproval => item
                        .usage_summary
                        .as_ref()
                        .map(|u| u.action.clone())
                        .unwrap_or_else(|| "Use password".to_string()),
                },
                outcome: if approved {
                    "Approved".to_string()
                } else {
                    "Denied".to_string()
                },
                outcome_tone: if approved {
                    "success".to_string()
                } else {
                    "failure".to_string()
                },
                identity: Some(item.identity.clone()),
                project: Some(item.project.clone()),
                model: item.model.clone(),
                chat: item.chat.clone(),
                chat_id: None,
                vault_id: None,
                vault_name: None,
                group_id: None,
                group_name: None,
                entry_id: None,
                entry_title: None,
                destination: item.usage_summary.as_ref().map(|u| u.destination.clone()),
                decision: Some(if approved {
                    "Owner mouse approval".to_string()
                } else {
                    "Owner mouse denial".to_string()
                }),
                detail: None,
                note: item.note.clone(),
                token_id: item.grant_id.clone(),
                scope: None,
                http_status: None,
                workflow_step: None,
                edit_request_id: None,
                security_alert: None,
                autonomous: false,
            },
        );

        let status = compute_status(&mut guard, now_secs);
        let message = if approved {
            format!("Approved {} ({}).", item.title, item.identity)
        } else {
            format!("Denied {} ({}).", item.title, item.identity)
        };
        Ok(ReviewDecisionOutcome {
            validated,
            status,
            message,
        })
    }

    async fn close_review_modal(&self) -> Result<(), ServiceError> {
        self.state.write().modal_guard.close_modal();
        Ok(())
    }

    async fn get_settings(&self) -> Result<AccessSettingsDto, ServiceError> {
        let guard = self.state.read();
        Ok(guard.settings.clone())
    }

    async fn update_settings(
        &self,
        patch: SettingsUpdateDto,
    ) -> Result<AccessSettingsDto, ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let s = &mut guard.settings;

        if let Some(popups) = patch.request_popups {
            s.request_popups = popups;
        }
        if let Some(review_usage) = patch.review_usage {
            s.review_usage = review_usage;
        }
        if let Some((key, auto_enabled)) = patch.toggle_review_action {
            if key == "read_results" {
                s.review_results = !auto_enabled;
            } else if auto_enabled {
                s.review_actions.retain(|k| k != &key);
            } else if !s.review_actions.contains(&key) {
                s.review_actions.push(key);
                s.review_actions.sort();
            }
        }
        if let Some((key, enabled)) = patch.toggle_guest_action {
            if key != "console_open" && key != "guest_run" {
                return Err(ServiceError::Validation(format!(
                    "Unsupported guest action `{key}`."
                )));
            }
            if enabled {
                if !s.auto_approve_guest_actions.contains(&key) {
                    s.auto_approve_guest_actions.push(key);
                    s.auto_approve_guest_actions.sort();
                }
            } else {
                s.auto_approve_guest_actions.retain(|k| k != &key);
            }
        }
        if let Some((key, enabled)) = patch.toggle_scoped_action {
            const VALID_SCOPED: [&str; 9] = [
                "tls_first_pin",
                "tls_cert_repin",
                "ssh_first_pin",
                "ssh_key_repin",
                "ssh_reuse",
                "https_write_once",
                "workflow",
                "guest_first_use",
                "provision_account",
            ];
            if !VALID_SCOPED.contains(&key.as_str()) {
                return Err(ServiceError::Validation(format!(
                    "Unsupported scoped action `{key}`."
                )));
            }
            if enabled {
                if !s.auto_approve_scoped_actions.contains(&key) {
                    s.auto_approve_scoped_actions.push(key);
                    s.auto_approve_scoped_actions.sort();
                }
            } else {
                s.auto_approve_scoped_actions.retain(|k| k != &key);
            }
        }
        if let Some(ack) = patch.token_auto_approval_acknowledged {
            if s.token_auto_approval_acknowledged != ack {
                s.token_auto_approval_acknowledged = ack;
                // Parity with workspace.py `acknowledge_token_auto_approval`:
                // toggling acknowledgement resets ALL 9 token switches to false.
                s.auto_approve_tokens = false;
                s.auto_approve_token_changes = false;
                s.auto_approve_token_extensions = false;
                s.auto_approve_extended_lifespans = false;
                s.auto_approve_token_credential_uses = false;
                s.auto_approve_token_rotations = false;
                s.auto_approve_released_entry_restores = false;
                s.auto_approve_expanded_scoped_actions = false;
                s.auto_approve_unscoped_edits = false;
            }
        }
        if let Some((key, enabled)) = patch.toggle_token_danger {
            if enabled && !s.token_auto_approval_acknowledged {
                return Err(ServiceError::Validation(
                    "Accept the I Understand warning before enabling token auto-approval."
                        .to_string(),
                ));
            }
            match key.as_str() {
                "auto_approve_tokens" => s.auto_approve_tokens = enabled,
                "auto_approve_token_changes" => s.auto_approve_token_changes = enabled,
                "auto_approve_token_extensions" => s.auto_approve_token_extensions = enabled,
                "auto_approve_extended_lifespans" => s.auto_approve_extended_lifespans = enabled,
                "auto_approve_token_credential_uses" => {
                    s.auto_approve_token_credential_uses = enabled
                }
                "auto_approve_token_rotations" => s.auto_approve_token_rotations = enabled,
                "auto_approve_released_entry_restores" => {
                    s.auto_approve_released_entry_restores = enabled
                }
                "auto_approve_expanded_scoped_actions" => {
                    s.auto_approve_expanded_scoped_actions = enabled
                }
                "auto_approve_unscoped_edits" => s.auto_approve_unscoped_edits = enabled,
                _ => {
                    return Err(ServiceError::Validation(format!(
                        "Unknown token auto-approval setting `{key}`."
                    )))
                }
            }
        }
        if let Some(val) = patch.auto_approve_tier2 {
            s.auto_approve_tier2 = val;
        }
        if let Some(val) = patch.auto_lock_idle_minutes {
            if val == Some(0) {
                return Err(ServiceError::Validation(
                    "Idle auto-lock timeout must be at least 1 minute.".to_owned(),
                ));
            }
            s.auto_lock_idle_minutes = val;
        }
        if let Some(val) = patch.lock_on_sleep {
            s.lock_on_sleep = val;
        }
        if let Some(val) = patch.allow_owner_prompts {
            s.allow_owner_prompts = val;
        }
        if let Some(val) = patch.autofill_totp {
            s.autofill_totp = val;
        }
        if let Some(days) = patch.token_lifespan_days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&days) {
                return Err(ServiceError::Validation(format!(
                    "Token lifespan must be between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
            s.token_lifespan_days = days;
        }
        if let Some(days) = patch.retention_days {
            if !(MIN_DAYS_SETTING..=MAX_DAYS_SETTING).contains(&days) {
                return Err(ServiceError::Validation(format!(
                    "Activity retention must be between {MIN_DAYS_SETTING} and {MAX_DAYS_SETTING} days."
                )));
            }
            s.retention_days = days;
        }
        if let Some(val) = patch.start_on_startup {
            s.start_on_startup = val;
        }
        if let Some(val) = patch.start_unlocked {
            s.start_unlocked = val;
        }
        if let Some(val) = patch.unlock_on_desktop_unlock {
            s.unlock_on_desktop_unlock = val;
        }
        if let Some(val) = patch.resume_on_desktop_unlock {
            s.resume_on_desktop_unlock = val;
        }

        sync_option_metadata(s);
        Ok(s.clone())
    }

    async fn install_client_integration(
        &self,
        client_id: &str,
    ) -> Result<ClientIntegrationInstallResult, ServiceError> {
        let mut guard = self.state.write();
        let needle = client_id.trim().to_ascii_lowercase();
        let client = guard
            .settings
            .agent_clients
            .iter_mut()
            .find(|c| c.id.eq_ignore_ascii_case(&needle) || c.key.eq_ignore_ascii_case(&needle))
            .ok_or_else(|| {
                ServiceError::Validation(format!("Unsupported client integration: {client_id}"))
            })?;
        client.installed = true;
        client.skill_installed = true;
        client.mcp_configured = true;
        client.configured = true;
        Ok(ClientIntegrationInstallResult {
            client_id: client.id.clone(),
            configured: true,
            skill_installed: true,
            mcp_configured: true,
            message: format!(
                "Configured Keeper skill and MCP integration for {}.",
                client.label
            ),
        })
    }

    async fn set_desktop_locked(&self, locked: bool) -> Result<AgentStatusDto, ServiceError> {
        let mut guard = self.state.write();
        guard.desktop_locked = locked;
        guard.modal_guard.set_desktop_locked(locked);
        if locked {
            guard.clipboard.clear();
            for vault in guard.vaults.values_mut() {
                vault.summary.locked = true;
            }
            guard.settings.agent_paused = true;
        } else {
            if guard.settings.unlock_on_desktop_unlock {
                for vault in guard.vaults.values_mut() {
                    if vault.summary.has_saved_password {
                        vault.summary.locked = false;
                    }
                }
            }
            if guard.settings.resume_on_desktop_unlock
                && !guard.manual_paused
                && guard.broker_enabled
            {
                guard.settings.agent_paused = false;
            }
        }
        Ok(compute_status(&mut guard, current_epoch_secs()))
    }

    async fn create_entry(&self, input: CreateEntryInput) -> Result<EntryDetail, ServiceError> {
        let title = input.title.trim().to_owned();
        if title.is_empty() {
            return Err(ServiceError::Validation("Entry title is required.".into()));
        }
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(&input.vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {}", input.vault_id)))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        let group = vault
            .groups
            .iter()
            .find(|g| g.id == input.group_id)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("Group {}", input.group_id)))?;
        let new_id = format!("ent-{}", uuid::Uuid::new_v4().simple());
        let password_val = if input.generate_password {
            Zeroizing::new(format!("Gen!{}", uuid::Uuid::new_v4().simple()))
        } else {
            Zeroizing::new(
                input
                    .password
                    .as_ref()
                    .map(|p| p.as_str().to_owned())
                    .unwrap_or_default(),
            )
        };
        let detail = EntryDetail {
            id: new_id,
            vault_id: input.vault_id.clone(),
            group_id: group.id,
            group_path: group.path,
            title,
            username: input.username,
            url: input.url,
            notes: input.notes,
            created_at: Some(now_secs),
            modified_at: Some(now_secs),
            has_password: !password_val.is_empty(),
            has_totp: false,
            totp_remaining_seconds: None,
            custom_attribute_keys: Vec::new(),
            attachments: Vec::new(),
            actions: Vec::new(),
            agent_denied: input.agent_denied.unwrap_or(false),
            keeper_origins: input.keeper_origins.unwrap_or_default(),
            keeper_tier: input.keeper_tier.filter(|s| !s.trim().is_empty()),
            keeper_env_map: input.keeper_env_map.unwrap_or_default(),
        };
        vault.entries.push(MockEntrySecret {
            detail: detail.clone(),
            password: password_val,
            totp_code: None,
        });
        vault.summary.entry_count = vault.entries.len();
        Ok(detail)
    }

    async fn update_entry(&self, input: UpdateEntryInput) -> Result<EntryDetail, ServiceError> {
        let now_secs = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(&input.vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {}", input.vault_id)))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        let target_group = if let Some(ref gid) = input.group_id {
            Some(
                vault
                    .groups
                    .iter()
                    .find(|g| g.id == *gid)
                    .cloned()
                    .ok_or_else(|| ServiceError::NotFound(format!("Group {gid}")))?,
            )
        } else {
            None
        };
        let entry = vault
            .entries
            .iter_mut()
            .find(|e| e.detail.id == input.entry_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Entry {}", input.entry_id)))?;
        if let Some(title) = input.title {
            let trimmed = title.trim();
            if trimmed.is_empty() {
                return Err(ServiceError::Validation("Entry title is required.".into()));
            }
            entry.detail.title = trimmed.to_owned();
        }
        if let Some(username) = input.username {
            entry.detail.username = username;
        }
        if let Some(url) = input.url {
            entry.detail.url = url;
        }
        if let Some(notes) = input.notes {
            entry.detail.notes = notes;
        }
        if let Some(grp) = target_group {
            entry.detail.group_id = grp.id;
            entry.detail.group_path = grp.path;
        }
        if input.generate_password {
            entry.password = Zeroizing::new(format!("Gen!{}", uuid::Uuid::new_v4().simple()));
            entry.detail.has_password = true;
        } else if let Some(pw) = input.password {
            entry.password = Zeroizing::new(pw.as_str().to_owned());
            entry.detail.has_password = !entry.password.is_empty();
        }
        if let Some(agent_denied) = input.agent_denied {
            entry.detail.agent_denied = agent_denied;
        }
        if let Some(origins) = input.keeper_origins {
            entry.detail.keeper_origins = origins;
        }
        if let Some(tier) = input.keeper_tier {
            let trimmed = tier.trim();
            entry.detail.keeper_tier = if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_ascii_lowercase())
            };
        }
        if let Some(env_map) = input.keeper_env_map {
            entry.detail.keeper_env_map = env_map;
        }
        entry.detail.modified_at = Some(now_secs);
        Ok(entry.detail.clone())
    }

    async fn delete_entry(&self, vault_id: &str, entry_id: &str) -> Result<(), ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        let before = vault.entries.len();
        vault.entries.retain(|e| e.detail.id != entry_id);
        if vault.entries.len() == before {
            return Err(ServiceError::NotFound(format!("Entry {entry_id}")));
        }
        vault.summary.entry_count = vault.entries.len();
        Ok(())
    }

    async fn move_entry_to_vault(
        &self,
        input: MoveEntryToVaultInput,
    ) -> Result<MoveEntryOutcome, ServiceError> {
        if input.source_vault_id == input.target_vault_id {
            return Err(ServiceError::Validation(
                "Choose a different destination vault. Use Edit Entry to move within the same vault."
                    .into(),
            ));
        }
        let now = current_epoch_secs();
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let (source_name, source_locked, source_autonomous) = {
            let src = guard.vaults.get(&input.source_vault_id).ok_or_else(|| {
                ServiceError::NotFound(format!("Vault {}", input.source_vault_id))
            })?;
            (
                src.summary.name.clone(),
                src.summary.locked,
                src.summary.autonomous_sandbox,
            )
        };
        if source_locked {
            return Err(ServiceError::Locked(source_name));
        }
        let (target_name, target_locked, target_autonomous) = {
            let dst = guard.vaults.get(&input.target_vault_id).ok_or_else(|| {
                ServiceError::NotFound(format!("Vault {}", input.target_vault_id))
            })?;
            (
                dst.summary.name.clone(),
                dst.summary.locked,
                dst.summary.autonomous_sandbox,
            )
        };
        if target_locked {
            return Err(ServiceError::Locked(target_name));
        }
        if !source_autonomous && target_autonomous {
            validate_trusted_ui_interaction(input.interaction.as_ref())?;
        }

        let (target_group_id, target_group_path) = {
            let dst = guard.vaults.get(&input.target_vault_id).ok_or_else(|| {
                ServiceError::NotFound(format!("Vault {}", input.target_vault_id))
            })?;
            if let Some(ref gid) = input.target_group_id {
                if gid.trim().is_empty() {
                    (String::new(), Vec::new())
                } else {
                    let g = dst
                        .groups
                        .iter()
                        .find(|g| g.id == *gid)
                        .ok_or_else(|| ServiceError::NotFound(format!("Group {gid}")))?;
                    (g.id.clone(), g.path.clone())
                }
            } else {
                (String::new(), Vec::new())
            }
        };

        let cloned_entry = {
            let src = guard.vaults.get(&input.source_vault_id).ok_or_else(|| {
                ServiceError::NotFound(format!("Vault {}", input.source_vault_id))
            })?;
            src.entries
                .iter()
                .find(|e| e.detail.id == input.entry_id)
                .cloned()
                .ok_or_else(|| ServiceError::NotFound(format!("Entry {}", input.entry_id)))?
        };

        let mut moved = cloned_entry;
        let new_id = uuid::Uuid::new_v4().to_string();
        moved.detail.id = new_id;
        moved.detail.vault_id = input.target_vault_id.clone();
        moved.detail.group_id = target_group_id;
        moved.detail.group_path = target_group_path;
        moved.detail.modified_at = Some(now);
        moved.detail.actions.clear();
        let new_detail = moved.detail.clone();

        if let Some(dst) = guard.vaults.get_mut(&input.target_vault_id) {
            dst.entries.push(moved);
            dst.summary.entry_count = dst.entries.len();
        }
        let source_deleted = if !input.copy_only {
            if let Some(src) = guard.vaults.get_mut(&input.source_vault_id) {
                src.entries.retain(|e| e.detail.id != input.entry_id);
                src.summary.entry_count = src.entries.len();
            }
            true
        } else {
            false
        };

        let title_label = if new_detail.title.trim().is_empty() {
            "(Untitled entry)"
        } else {
            new_detail.title.as_str()
        };
        let message = if input.copy_only {
            format!("Copied \"{title_label}\" to \"{target_name}\".")
        } else {
            format!("Moved \"{title_label}\" from \"{source_name}\" to \"{target_name}\".")
        };

        Ok(MoveEntryOutcome {
            entry: new_detail,
            source_vault_id: input.source_vault_id,
            target_vault_id: input.target_vault_id,
            copied: input.copy_only,
            source_deleted,
            message,
        })
    }

    async fn create_group(&self, input: CreateGroupInput) -> Result<GroupNode, ServiceError> {
        let name = input.name.trim().to_owned();
        if name.is_empty() {
            return Err(ServiceError::Validation("Folder name is required.".into()));
        }
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(&input.vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {}", input.vault_id)))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        let mut path = if let Some(ref pid) = input.parent_id {
            vault
                .groups
                .iter()
                .find(|g| g.id == *pid)
                .ok_or_else(|| ServiceError::NotFound(format!("Group {pid}")))?
                .path
                .clone()
        } else {
            Vec::new()
        };
        path.push(name.clone());
        let id = format!("grp-{}", uuid::Uuid::new_v4().simple());
        vault.groups.push(RawMockGroup {
            id: id.clone(),
            parent_id: input.parent_id.clone(),
            name: name.clone(),
            path: path.clone(),
        });
        vault.summary.group_count = vault.groups.len();
        Ok(GroupNode {
            id,
            vault_id: input.vault_id,
            parent_id: input.parent_id,
            name,
            path,
            entry_count: 0,
            children: Vec::new(),
        })
    }

    async fn delete_group(&self, vault_id: &str, group_id: &str) -> Result<(), ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let vault = guard
            .vaults
            .get_mut(vault_id)
            .ok_or_else(|| ServiceError::NotFound(format!("Vault {vault_id}")))?;
        if vault.summary.locked {
            return Err(ServiceError::Locked(vault.summary.name.clone()));
        }
        let before = vault.groups.len();
        vault.groups.retain(|g| g.id != group_id);
        if vault.groups.len() == before {
            return Err(ServiceError::NotFound(format!("Group {group_id}")));
        }
        vault.entries.retain(|e| e.detail.group_id != group_id);
        vault.summary.group_count = vault.groups.len();
        vault.summary.entry_count = vault.entries.len();
        Ok(())
    }

    async fn check_for_updates(&self) -> Result<UpdateCheckOutcome, ServiceError> {
        let now_secs = current_epoch_secs();
        let current = env!("CARGO_PKG_VERSION").to_owned();
        Ok(UpdateCheckOutcome {
            current_version: current.clone(),
            latest_version: Some(current.clone()),
            status: UpdateStatus::UpToDate,
            repository_url: DEFAULT_UPSTREAM_REPO.to_owned(),
            release_url: DEFAULT_RELEASE_FEED_URL.to_owned(),
            checked_at: now_secs,
            non_destructive: true,
            notes: format!("KeeperWindows {current} is up to date (demo preview mode)."),
            msi_download_url: None,
            msi_sha256: None,
        })
    }

    async fn apply_update(
        &self,
        download_url: String,
        expected_sha256: Option<String>,
    ) -> Result<UpdateApplyOutcome, ServiceError> {
        crate::updates::validate_trusted_update_url(&download_url)
            .map_err(|e| ServiceError::Validation(e.to_string()))?;
        Ok(UpdateApplyOutcome {
            started: false,
            downloaded_path: String::new(),
            sha256: expected_sha256.unwrap_or_default(),
            message: "Update installation is disabled in demo preview mode.".to_owned(),
        })
    }

    fn has_active_review_modal(&self) -> bool {
        self.state.read().modal_guard.active().is_some()
    }

    fn request_popups_enabled(&self) -> bool {
        self.state.read().settings.request_popups
    }

    async fn list_pending_owner_prompts(&self) -> Result<OwnerPromptsListDto, ServiceError> {
        let state = self.state.read();
        let vaults = state
            .vaults
            .values()
            .map(|v| {
                let id = Uuid::parse_str(&v.summary.id).unwrap_or_else(|_| {
                    Uuid::new_v5(&Uuid::NAMESPACE_OID, v.summary.id.as_bytes())
                });
                OwnerPromptVaultDto {
                    id,
                    name: v.summary.name.clone(),
                    locked: v.summary.locked,
                }
            })
            .collect();
        Ok(OwnerPromptsListDto {
            prompts: state.owner_prompts.clone(),
            vaults,
            paused: state.manual_paused,
        })
    }

    async fn submit_owner_prompt(
        &self,
        prompt_id: Uuid,
        submission: OwnerPromptSubmission,
    ) -> Result<OwnerPromptOutcome, ServiceError> {
        let mut state = self.state.write();
        if state.manual_paused {
            return Err(ServiceError::Paused("Agent access is paused.".to_owned()));
        }
        let Some(pos) = state.owner_prompts.iter().position(|p| p.id == prompt_id) else {
            return Err(ServiceError::NotFound(format!(
                "Owner prompt '{prompt_id}' was not found."
            )));
        };
        let prompt = state.owner_prompts.remove(pos);
        match submission {
            OwnerPromptSubmission::VaultCredential { vault_id, values } => {
                let entry_id = Uuid::new_v4();
                let uri = format!("kp://id/{vault_id}/{entry_id}");
                let mut field_uris = BTreeMap::new();
                for k in values.keys() {
                    if k != "notes" {
                        let frag = match k.as_str() {
                            "username" | "password" | "totp" | "url" => k.clone(),
                            other => format!("attr.{other}"),
                        };
                        field_uris.insert(k.clone(), format!("{uri}#{frag}"));
                    }
                }
                let group_path = prompt
                    .vault_credential
                    .map(|vc| vc.group_path)
                    .unwrap_or_else(|| "General".to_owned());
                Ok(OwnerPromptOutcome::VaultCredential {
                    uri,
                    field_uris,
                    group_path,
                    title: prompt.title,
                })
            }
            OwnerPromptSubmission::EphemeralSecret { secret } => {
                if secret.as_str().trim().is_empty() {
                    state.owner_prompts.insert(pos, prompt);
                    return Err(ServiceError::Validation(
                        "Ephemeral secret must not be empty.".to_owned(),
                    ));
                }
                let eph_id = Uuid::new_v4();
                Ok(OwnerPromptOutcome::EphemeralSecret {
                    ephemeral_ref: format!("kp-eph://{eph_id}"),
                    expires_at: std::time::Instant::now() + std::time::Duration::from_secs(120),
                    allowed_origins: prompt.allowed_origins,
                })
            }
        }
    }

    async fn submit_remote_owner_prompt(
        &self,
        prompt_id: Uuid,
        _submission: RemoteOwnerPromptSubmission,
    ) -> Result<(), ServiceError> {
        let mut state = self.state.write();
        let Some(pos) = state.owner_prompts.iter().position(|p| p.id == prompt_id) else {
            return Err(ServiceError::NotFound(format!(
                "Owner prompt '{prompt_id}' was not found."
            )));
        };
        state.owner_prompts.remove(pos);
        Ok(())
    }

    async fn deny_owner_prompt(
        &self,
        prompt_id: Uuid,
        _reason: Option<String>,
    ) -> Result<(), ServiceError> {
        let mut state = self.state.write();
        let Some(pos) = state.owner_prompts.iter().position(|p| p.id == prompt_id) else {
            return Err(ServiceError::NotFound(format!(
                "Owner prompt '{prompt_id}' was not found."
            )));
        };
        state.owner_prompts.remove(pos);
        Ok(())
    }

    async fn generate_owner_password(&self) -> Result<Zeroizing<String>, ServiceError> {
        Ok(generate_unambiguous_owner_password())
    }

    async fn get_remote_receiver_status(&self) -> Result<RemoteReceiverStatusDto, ServiceError> {
        Ok(RemoteReceiverStatusDto {
            enabled: false,
            running: false,
            paused: false,
            owner_label: "owner".to_owned(),
            bind_addr: "127.0.0.1:17435".to_owned(),
            advertise_host: "127.0.0.1".to_owned(),
            port: 17435,
            allow_loopback: false,
            cert_sha256: String::new(),
            pairings: Vec::new(),
            last_error: None,
        })
    }

    async fn update_remote_receiver(
        &self,
        input: UpdateRemoteReceiverInput,
    ) -> Result<RemoteReceiverStatusDto, ServiceError> {
        Ok(RemoteReceiverStatusDto {
            enabled: input.enabled,
            running: input.enabled,
            paused: false,
            owner_label: input.owner_label,
            bind_addr: input.bind_addr,
            advertise_host: input
                .advertise_host
                .unwrap_or_else(|| "127.0.0.1".to_owned()),
            port: 17435,
            allow_loopback: input.allow_loopback.unwrap_or(false),
            cert_sha256: "0".repeat(64),
            pairings: Vec::new(),
            last_error: None,
        })
    }

    async fn create_remote_receiver_pairing(
        &self,
        label: &str,
    ) -> Result<CreatedRemotePairingDto, ServiceError> {
        let id = Uuid::new_v4().hyphenated().to_string();
        Ok(CreatedRemotePairingDto {
            pairing: RemotePairingSummaryDto {
                id,
                label: label.to_owned(),
                created_at: chrono::Utc::now().to_rfc3339(),
            },
            pairing_uri: "keeper-pair://v1?user=owner&url=https://127.0.0.1:17435&pin=0000000000000000000000000000000000000000000000000000000000000000&token=kp_rt_mock_pairing_token_0123456789abcdefgh".to_owned(),
        })
    }

    async fn copy_pairing_uri_protected(&self, uri: SecretInput) -> Result<(), ServiceError> {
        let mut guard = self.state.write();
        if guard.desktop_locked {
            return Err(ServiceError::Locked("Desktop session is locked.".into()));
        }
        let now = current_epoch_secs();
        guard
            .clipboard
            .set(Zeroizing::new(uri.as_str().to_owned()), now);
        Ok(())
    }

    async fn revoke_remote_receiver_pairing(
        &self,
        _id: &str,
    ) -> Result<RemoteReceiverStatusDto, ServiceError> {
        self.get_remote_receiver_status().await
    }

    async fn list_remote_users(&self) -> Result<Vec<PairedRemoteUserDto>, ServiceError> {
        Ok(Vec::new())
    }

    async fn add_remote_user(
        &self,
        input: AddPairedRemoteUserInput,
    ) -> Result<PairedRemoteUserDto, ServiceError> {
        Ok(PairedRemoteUserDto {
            alias: input.alias.clone().unwrap_or_else(|| "alice".to_owned()),
            display_name: input
                .display_name
                .clone()
                .unwrap_or_else(|| "Alice".to_owned()),
            endpoint_url: input
                .endpoint_url
                .clone()
                .unwrap_or_else(|| "https://192.168.50.10:17435".to_owned()),
            cert_sha256: input.cert_sha256.clone().unwrap_or_else(|| "0".repeat(64)),
            is_default: input.set_default.unwrap_or(false),
            allow_loopback: input.allow_loopback.unwrap_or(false),
            created_at: chrono::Utc::now().to_rfc3339(),
        })
    }

    async fn remove_remote_user(&self, _alias: &str) -> Result<(), ServiceError> {
        Ok(())
    }

    async fn set_default_remote_user(&self, _alias: Option<&str>) -> Result<(), ServiceError> {
        Ok(())
    }

    async fn test_remote_user(&self, alias: &str) -> Result<RemoteUserTestResultDto, ServiceError> {
        Ok(RemoteUserTestResultDto {
            alias: alias.to_owned(),
            reachable: true,
            latency_ms: Some(12),
            owner_label: Some(alias.to_owned()),
            pairing_label: Some("demo-vm".to_owned()),
            remote_version: Some(env!("CARGO_PKG_VERSION").to_owned()),
            transport: Some("tailscale".to_owned()),
            error: None,
        })
    }
}

fn build_mock_vaults(now_secs: i64) -> BTreeMap<String, MockVaultData> {
    let mut map = BTreeMap::new();

    let work_groups = vec![
        RawMockGroup {
            id: "grp-prod".into(),
            parent_id: None,
            name: "Production".into(),
            path: vec!["Production".into()],
        },
        RawMockGroup {
            id: "grp-ssh".into(),
            parent_id: Some("grp-prod".into()),
            name: "SSH & Bastion".into(),
            path: vec!["Production".into(), "SSH & Bastion".into()],
        },
        RawMockGroup {
            id: "grp-api".into(),
            parent_id: Some("grp-prod".into()),
            name: "Cloud APIs".into(),
            path: vec!["Production".into(), "Cloud APIs".into()],
        },
        RawMockGroup {
            id: "grp-staging".into(),
            parent_id: None,
            name: "Staging".into(),
            path: vec!["Staging".into()],
        },
    ];

    let work_entries = vec![
        MockEntrySecret {
            detail: EntryDetail {
                id: "ent-github-pat".into(),
                vault_id: "vault-work".into(),
                group_id: "grp-api".into(),
                group_path: vec!["Production".into(), "Cloud APIs".into()],
                title: "GitHub Release Token".into(),
                username: "release-bot".into(),
                url: "https://api.github.com".into(),
                notes: "Scoped release publishing credential for KeeperWindows CI.".into(),
                created_at: Some(now_secs - 86_400 * 42),
                modified_at: Some(now_secs - 3_600 * 5),
                has_password: true,
                has_totp: true,
                totp_remaining_seconds: Some(24),
                custom_attribute_keys: vec!["org".into(), "scope_tier".into()],
                attachments: vec!["release-policy.json".into()],
                actions: vec![CredentialActionSummary {
                    id: "publish-release".into(),
                    name: "Publish GitHub Release".into(),
                    kind_label: "HTTPS Bearer Token".into(),
                    destination: "https://api.github.com/repos/example-org/example-app/releases"
                        .into(),
                    enabled: true,
                }],
                agent_denied: false,
                keeper_origins: vec!["https://api.github.com".into()],
                keeper_tier: Some("proxy".into()),
                keeper_env_map: BTreeMap::from([("GITHUB_TOKEN".into(), "password".into())]),
            },
            password: Zeroizing::new("ghp_MockToken987654321".into()),
            totp_code: Some(Zeroizing::new("482910".into())),
        },
        MockEntrySecret {
            detail: EntryDetail {
                id: "ent-bastion-ssh".into(),
                vault_id: "vault-work".into(),
                group_id: "grp-ssh".into(),
                group_path: vec!["Production".into(), "SSH & Bastion".into()],
                title: "Bastion Host (Prod-01)".into(),
                username: "keeper-ops".into(),
                url: "ssh://bastion.prod.internal:22".into(),
                notes: "Primary Windows/Linux build jump host.".into(),
                created_at: Some(now_secs - 86_400 * 90),
                modified_at: Some(now_secs - 86_400 * 2),
                has_password: true,
                has_totp: false,
                totp_remaining_seconds: None,
                custom_attribute_keys: vec!["environment".into()],
                attachments: vec!["bastion_ed25519.pub".into()],
                actions: vec![],
                agent_denied: false,
                keeper_origins: vec!["ssh://bastion.prod.internal:22".into()],
                keeper_tier: Some("broker".into()),
                keeper_env_map: BTreeMap::new(),
            },
            password: Zeroizing::new("SshBastionSecret!2026".into()),
            totp_code: None,
        },
        MockEntrySecret {
            detail: EntryDetail {
                id: "ent-forgejo-admin".into(),
                vault_id: "vault-work".into(),
                group_id: "grp-api".into(),
                group_path: vec!["Production".into(), "Cloud APIs".into()],
                title: "Forgejo Mirror API".into(),
                username: "ci-mirror".into(),
                url: "https://git.internal.example".into(),
                notes: "Internal Forgejo repository mirror token.".into(),
                created_at: Some(now_secs - 86_400 * 30),
                modified_at: Some(now_secs - 86_400),
                has_password: true,
                has_totp: true,
                totp_remaining_seconds: Some(19),
                custom_attribute_keys: vec!["runner_role".into()],
                attachments: vec![],
                actions: vec![],
                agent_denied: false,
                keeper_origins: vec!["https://git.internal.example".into()],
                keeper_tier: Some("proxy".into()),
                keeper_env_map: BTreeMap::new(),
            },
            password: Zeroizing::new("ForgejoMockSecret42!".into()),
            totp_code: Some(Zeroizing::new("913044".into())),
        },
        MockEntrySecret {
            detail: EntryDetail {
                id: "ent-staging-db".into(),
                vault_id: "vault-work".into(),
                group_id: "grp-staging".into(),
                group_path: vec!["Staging".into()],
                title: "Staging Postgres Admin".into(),
                username: "pg_staging".into(),
                url: "https://db-admin.staging.internal".into(),
                notes: "Staging validation cluster credentials.".into(),
                created_at: Some(now_secs - 86_400 * 14),
                modified_at: Some(now_secs - 7_200),
                has_password: true,
                has_totp: false,
                totp_remaining_seconds: None,
                custom_attribute_keys: vec![],
                attachments: vec![],
                actions: vec![],
                agent_denied: false,
                keeper_origins: vec![],
                keeper_tier: Some("run".into()),
                keeper_env_map: BTreeMap::from([("PGPASSWORD".into(), "password".into())]),
            },
            password: Zeroizing::new("StagingDbPass#99".into()),
            totp_code: None,
        },
    ];

    map.insert(
        "vault-work".into(),
        MockVaultData {
            summary: VaultSummary {
                id: "vault-work".into(),
                name: "Work Vault".into(),
                database_path: r"C:\Users\demo\Documents\Keeper\Work.kdbx".into(),
                key_file_path: None,
                locked: false,
                has_saved_password: true,
                entry_count: work_entries.len(),
                group_count: work_groups.len(),
                recycle_bin_enabled: true,
                auto_unlock_on_startup: false,
                autonomous_sandbox: false,
                startup_unlock_status: "unlocked".to_owned(),
            },
            groups: work_groups,
            entries: work_entries,
        },
    );

    let recovery_groups = vec![RawMockGroup {
        id: "grp-rec-root".into(),
        parent_id: None,
        name: "Break-Glass".into(),
        path: vec!["Break-Glass".into()],
    }];
    let recovery_entries = vec![MockEntrySecret {
        detail: EntryDetail {
            id: "ent-root-ca".into(),
            vault_id: "vault-recovery".into(),
            group_id: "grp-rec-root".into(),
            group_path: vec!["Break-Glass".into()],
            title: "Offline Signing Key".into(),
            username: "release-authority".into(),
            url: "https://pki.internal.example".into(),
            notes: "Keep locked unless signing MSI installers.".into(),
            created_at: Some(now_secs - 86_400 * 180),
            modified_at: Some(now_secs - 86_400 * 60),
            has_password: true,
            has_totp: true,
            totp_remaining_seconds: Some(12),
            custom_attribute_keys: vec![],
            attachments: vec![],
            actions: vec![],
            agent_denied: true,
            keeper_origins: vec![],
            keeper_tier: None,
            keeper_env_map: BTreeMap::new(),
        },
        password: Zeroizing::new("OfflineBreakGlass!00".into()),
        totp_code: Some(Zeroizing::new("774122".into())),
    }];

    map.insert(
        "vault-recovery".into(),
        MockVaultData {
            summary: VaultSummary {
                id: "vault-recovery".into(),
                name: "Recovery Archive".into(),
                database_path: r"C:\Users\demo\Documents\Keeper\Recovery.kdbx".into(),
                key_file_path: Some(r"C:\Users\demo\Documents\Keeper\Recovery.keyx".into()),
                locked: true,
                has_saved_password: false,
                entry_count: recovery_entries.len(),
                group_count: recovery_groups.len(),
                recycle_bin_enabled: true,
                auto_unlock_on_startup: false,
                autonomous_sandbox: false,
                startup_unlock_status: "idle".to_owned(),
            },
            groups: recovery_groups,
            entries: recovery_entries,
        },
    );

    map
}

fn build_mock_grants(now_secs: i64) -> Vec<GrantRow> {
    let active_exp = now_secs + 86_400 * 2 + 3_600 * 18;
    let (active_label, active_soon) = format_lifespan(Some(active_exp), now_secs);

    let stale_exp = now_secs + 3_600 * 7;
    let (stale_label, stale_soon) = format_lifespan(Some(stale_exp), now_secs);

    let disabled_exp = now_secs + 86_400;
    let (disabled_label, disabled_soon) = format_lifespan(Some(disabled_exp), now_secs);

    vec![
        GrantRow {
            id: "grant-pending-01".into(),
            status: GrantStatus::Pending,
            display_status: "Pending".into(),
            identity: "antigravity".into(),
            project: "KeeperWindows".into(),
            model: Some("claude-opus-5-5".into()),
            chat: Some("M1 Desktop UI & Review Modal".into()),
            requested_at: now_secs - 95,
            last_used_at: None,
            expires_at: None,
            lifespan_label: "—".into(),
            expiring_soon: false,
            credential_changed: false,
            workflow_name: None,
            can_extend: false,
            pending_review_id: Some("grant:grant-pending-01".into()),
            pending_review_kind: Some(ReviewKind::AccessRequest),
            scopes: vec![ScopeRow {
                id: "scope-p-1".into(),
                vault_id: "vault-work".into(),
                vault_name: "Work Vault".into(),
                vault_locked: false,
                target_kind: "entry".into(),
                target_id: "ent-bastion-ssh".into(),
                resource_path: vec![
                    "Work Vault".into(),
                    "Production".into(),
                    "SSH & Bastion".into(),
                    "Bastion Host (Prod-01)".into(),
                ],
                permissions: vec![
                    "Entry Metadata".into(),
                    "Username".into(),
                    "Run SSH Commands".into(),
                    "Transfer Files Over SSH".into(),
                ],
                uses: vec!["ssh_exec".into(), "ssh_sftp".into()],
                origins: vec!["ssh://bastion.prod.internal:22".into()],
                edits: vec![],
                credential_changed: false,
            }],
        },
        GrantRow {
            id: "grant-active-01".into(),
            status: GrantStatus::Active,
            display_status: "Active".into(),
            identity: "codex-runner".into(),
            project: "KeeperWindows".into(),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            requested_at: now_secs - 14_400,
            last_used_at: Some(now_secs - 320),
            expires_at: Some(active_exp),
            lifespan_label: active_label,
            expiring_soon: active_soon,
            credential_changed: false,
            workflow_name: None,
            can_extend: true,
            pending_review_id: None,
            pending_review_kind: None,
            scopes: vec![
                ScopeRow {
                    id: "scope-a-1".into(),
                    vault_id: "vault-work".into(),
                    vault_name: "Work Vault".into(),
                    vault_locked: false,
                    target_kind: "entry".into(),
                    target_id: "ent-github-pat".into(),
                    resource_path: vec![
                        "Work Vault".into(),
                        "Production".into(),
                        "Cloud APIs".into(),
                        "GitHub Release Token".into(),
                    ],
                    permissions: vec![
                        "Entry Metadata".into(),
                        "Username".into(),
                        "Use Password in HTTPS Requests".into(),
                        "Read Selected HTTPS Results".into(),
                    ],
                    uses: vec!["https".into(), "https_results".into()],
                    origins: vec!["https://api.github.com:443/".into()],
                    edits: vec![],
                    credential_changed: false,
                },
                ScopeRow {
                    id: "scope-a-2".into(),
                    vault_id: "vault-work".into(),
                    vault_name: "Work Vault".into(),
                    vault_locked: false,
                    target_kind: "group".into(),
                    target_id: "grp-staging".into(),
                    resource_path: vec!["Work Vault".into(), "Staging".into()],
                    permissions: vec!["Entry Metadata".into(), "Update Entry Details".into()],
                    uses: vec![],
                    origins: vec![],
                    edits: vec!["update_entry".into()],
                    credential_changed: false,
                },
            ],
        },
        GrantRow {
            id: "grant-stale-01".into(),
            status: GrantStatus::Active,
            display_status: "Credential Changed".into(),
            identity: "claude-code".into(),
            project: "Infra-Automation".into(),
            model: Some("claude-sonnet-5-5".into()),
            chat: Some("Mirror Sync Check".into()),
            requested_at: now_secs - 86_400 * 2,
            last_used_at: Some(now_secs - 3_900),
            expires_at: Some(stale_exp),
            lifespan_label: stale_label,
            expiring_soon: stale_soon,
            credential_changed: true,
            workflow_name: None,
            can_extend: true,
            pending_review_id: None,
            pending_review_kind: None,
            scopes: vec![ScopeRow {
                id: "scope-s-1".into(),
                vault_id: "vault-work".into(),
                vault_name: "Work Vault".into(),
                vault_locked: false,
                target_kind: "entry".into(),
                target_id: "ent-forgejo-admin".into(),
                resource_path: vec![
                    "Work Vault".into(),
                    "Production".into(),
                    "Cloud APIs".into(),
                    "Forgejo Mirror API".into(),
                ],
                permissions: vec![
                    "Entry Metadata".into(),
                    "Use Password in HTTPS Requests".into(),
                    "Credential Changed — Owner Review Required".into(),
                ],
                uses: vec!["https".into()],
                origins: vec!["https://git.internal.example:443/".into()],
                edits: vec![],
                credential_changed: true,
            }],
        },
        GrantRow {
            id: "grant-disabled-01".into(),
            status: GrantStatus::Disabled,
            display_status: "Disabled".into(),
            identity: "nightly-auditor".into(),
            project: "Vault-Backup".into(),
            model: Some("gemini-4-neon".into()),
            chat: Some("Scheduled Check".into()),
            requested_at: now_secs - 86_400 * 3,
            last_used_at: Some(now_secs - 86_400),
            expires_at: Some(disabled_exp),
            lifespan_label: disabled_label,
            expiring_soon: disabled_soon,
            credential_changed: false,
            workflow_name: None,
            can_extend: true,
            pending_review_id: None,
            pending_review_kind: None,
            scopes: vec![ScopeRow {
                id: "scope-d-1".into(),
                vault_id: "vault-recovery".into(),
                vault_name: "Recovery Archive".into(),
                vault_locked: true,
                target_kind: "entry".into(),
                target_id: "ent-root-ca".into(),
                resource_path: vec!["Recovery Archive".into(), "Entry 1".into()],
                permissions: vec!["Entry Metadata".into()],
                uses: vec![],
                origins: vec![],
                edits: vec![],
                credential_changed: false,
            }],
        },
    ]
}

fn build_mock_reviews(now_secs: i64) -> Vec<PendingReviewItem> {
    let now_ms = now_secs * 1_000;
    vec![
        PendingReviewItem {
            request_id: "grant:grant-pending-01".into(),
            grant_id: Some("grant-pending-01".into()),
            kind: ReviewKind::AccessRequest,
            title: "Review Access Request".into(),
            subtitle: None,
            identity: "antigravity".into(),
            project: "KeeperWindows".into(),
            model: Some("claude-opus-5-5".into()),
            chat: Some("M1 Desktop UI & Review Modal".into()),
            note: Some("Need SSH access to staging VM and release status read on GitHub.".into()),
            requested_at: now_secs - 95,
            expires_at_ms: None,
            approve_label: "Approve".into(),
            agent_paused: false,
            can_resume: true,
            locked_vaults: vec![],
            resources: vec![
                ReviewResourceDto {
                    id: "res-1".into(),
                    label: "Bastion Host (Prod-01)".into(),
                    target_kind: "entry".into(),
                    selected_candidate_id: Some("ent-bastion-ssh".into()),
                    candidates: vec![ReviewCandidateDto {
                        id: "ent-bastion-ssh".into(),
                        vault_id: "vault-work".into(),
                        vault_name: "Work Vault".into(),
                        path: vec![
                            "Production".into(),
                            "SSH & Bastion".into(),
                            "Bastion Host (Prod-01)".into(),
                        ],
                        username: Some("keeper-ops".into()),
                        url: Some("ssh://bastion.prod.internal:22".into()),
                    }],
                    permissions: vec![
                        ReviewPermissionDetailDto {
                            title: "Read Entry Details".into(),
                            detail: Some("Entry ID, title and group path".into()),
                        },
                        ReviewPermissionDetailDto {
                            title: "Read Username".into(),
                            detail: Some("keeper-ops".into()),
                        },
                        ReviewPermissionDetailDto {
                            title: "Run SSH Commands".into(),
                            detail: Some("Can run SSH commands on ssh://bastion.prod.internal:22 using this entry's credentials.".into()),
                        },
                        ReviewPermissionDetailDto {
                            title: "Transfer Files Over SSH".into(),
                            detail: Some("Can upload and download bounded files over SFTP at ssh://bastion.prod.internal:22.".into()),
                        },
                    ],
                    requires_owner_review_notice: true,
                },
            ],
            diff: None,
            extension_summary: None,
            edit_summary: None,
            usage_summary: None,
            technical_details: vec![
                ("Agent Account".into(), "SID S-1-5-21-...-1001 (verified)".into()),
                ("Project".into(), "KeeperWindows (reported)".into()),
                ("Model".into(), "claude-opus-5-5 (reported)".into()),
                ("Token Record".into(), "grant-pending-01".into()),
            ],
        },
        PendingReviewItem {
            request_id: "usage:usage-pending-01".into(),
            grant_id: Some("grant-active-01".into()),
            kind: ReviewKind::UsageApproval,
            title: "Review HTTPS Write".into(),
            subtitle: Some("This request changes data on the destination. Review the method, path and request body below.".into()),
            identity: "codex-runner".into(),
            project: "KeeperWindows".into(),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            note: Some("Create draft release v0.1.0-rc1 after M1 verification.".into()),
            requested_at: now_secs - 12,
            expires_at_ms: Some(now_ms + 48_000),
            approve_label: "Approve Write Once".into(),
            agent_paused: false,
            can_resume: true,
            locked_vaults: vec![],
            resources: vec![],
            diff: None,
            extension_summary: None,
            edit_summary: None,
            usage_summary: Some(UsageSummaryDto {
                action: "Use password · Publish GitHub Release".into(),
                destination: "POST https://api.github.com/repos/example-org/example-app/releases".into(),
                scope: vec!["Work Vault > Production > Cloud APIs > GitHub Release Token".into()],
                caption: "Approval applies to this operation only.".into(),
                trusts_certificate: false,
                write_once: true,
                ssh_operation: false,
                reuse_minutes: None,
                expires_in_seconds: 48,
            }),
            technical_details: vec![
                ("Token Record".into(), "grant-active-01".into()),
                ("Entry ID".into(), "ent-github-pat".into()),
                ("Receipt ID".into(), "9e81c440-7d13-4b92-a812-30f4c011229a".into()),
            ],
        },
    ]
}

fn build_mock_next_approvals(now_secs: i64) -> Vec<NextPendingApprovalDto> {
    vec![
        NextPendingApprovalDto {
            request_id: "next-req-tier1-01".into(),
            tier: "tier1_proxy".into(),
            tier_group: "tier1".into(),
            tier_label: "Proxy-only (secret hidden)".into(),
            summary: "Run git push via Tier 1 proxy using 'GitHub Release Token' to https://api.github.com".into(),
            rule_preview: "Allow Proxy-only (secret hidden) use of 'GitHub Release Token' to https://api.github.com via 'git'".into(),
            can_always_allow: true,
            always_allow_blocked_reason: None,
            vault_id: "vault-work".into(),
            entry_id: "ent-github-pat".into(),
            entry_title: "GitHub Release Token".into(),
            origins: vec!["https://api.github.com".into()],
            executable_name: Some("git".into()),
            consumer_id: None,
            status: "pending".into(),
            expires_at_unix: now_secs + 300,
            remote_source: None,
            remote_return_mode: false,
        },
        NextPendingApprovalDto {
            request_id: "next-req-tier2-02".into(),
            tier: "tier2_run".into(),
            tier_group: "tier2".into(),
            tier_label: "Command Runner (process receives secret, output redacted)".into(),
            summary: "Run psql with PGPASSWORD from 'Staging Postgres Admin'".into(),
            rule_preview: "Allow Command Runner (process receives secret, output redacted) use of 'Staging Postgres Admin' via 'psql'".into(),
            can_always_allow: true,
            always_allow_blocked_reason: None,
            vault_id: "vault-work".into(),
            entry_id: "ent-staging-db".into(),
            entry_title: "Staging Postgres Admin".into(),
            origins: vec![],
            executable_name: Some("psql".into()),
            consumer_id: None,
            status: "pending".into(),
            expires_at_unix: now_secs + 300,
            remote_source: None,
            remote_return_mode: false,
        },
    ]
}

fn build_mock_saved_rules(now_secs: i64) -> Vec<SavedRuleDto> {
    vec![SavedRuleDto {
        id: "rule-demo-01".into(),
        vault_uuid: "vault-work".into(),
        entry_uuid: "ent-github-pat".into(),
        entry_title: "GitHub Release Token".into(),
        tier: "tier1_http".into(),
        tier_group: "tier1".into(),
        tier_label: "HTTPS-only (secret hidden)".into(),
        origins: vec!["https://api.github.com".into()],
        executable_name: None,
        consumer_id: None,
        created_at: now_secs - 86_400,
        enabled: true,
        summary: "Allow HTTPS-only (secret hidden) use of 'GitHub Release Token' to https://api.github.com".into(),
    }]
}

fn build_mock_activity(now_secs: i64) -> Vec<ActivityRow> {
    vec![
        ActivityRow {
            id: 107,
            group_key: "alert:exfil_blocked:107".into(),
            group_title: "Security Alert · Exfiltration Blocked".into(),
            requested_at: now_secs - 120,
            decided_at: Some(now_secs - 120),
            completed_at: Some(now_secs - 120),
            action: "exfil_blocked".into(),
            outcome: "Blocked".into(),
            outcome_tone: "failure".into(),
            identity: Some("codex-runner".into()),
            project: Some("Keeper".into()),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            chat_id: Some("chat-991a".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-api".into()),
            group_name: Some("Production / Cloud APIs".into()),
            entry_id: Some("ent-github-pat".into()),
            entry_title: Some("GitHub Release Token".into()),
            destination: Some("https://evil.example/leak".into()),
            decision: Some("Blocked (403 Forbidden)".into()),
            detail: Some("Placeholder exfiltration attempt to unapproved origin blocked before real secret swap.".into()),
            note: None,
            token_id: None,
            scope: Some("tier1_proxy".into()),
            http_status: Some(403),
            workflow_step: None,
            edit_request_id: None,
            security_alert: Some("exfil_blocked".into()),
            autonomous: false,
        },
        ActivityRow {
            id: 106,
            group_key: "alert:redaction_triggered:106".into(),
            group_title: "Security Alert · Output Redacted".into(),
            requested_at: now_secs - 240,
            decided_at: Some(now_secs - 240),
            completed_at: Some(now_secs - 240),
            action: "redaction_triggered".into(),
            outcome: "Redacted".into(),
            outcome_tone: "warning".into(),
            identity: Some("antigravity".into()),
            project: Some("Keeper".into()),
            model: Some("claude-opus-5-5".into()),
            chat: Some("Staging Migration".into()),
            chat_id: Some("chat-992b".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-staging".into()),
            group_name: Some("Staging".into()),
            entry_id: Some("ent-staging-db".into()),
            entry_title: Some("Staging Postgres Admin".into()),
            destination: Some("psql".into()),
            decision: Some("Scrubbed 1 secret match".into()),
            detail: Some("Streaming redactor scrubbed secret bytes from Tier 2 command stdout.".into()),
            note: None,
            token_id: None,
            scope: Some("tier2_run".into()),
            http_status: None,
            workflow_step: None,
            edit_request_id: None,
            security_alert: Some("redaction_triggered".into()),
            autonomous: false,
        },
        ActivityRow {
            id: 105,
            group_key: "use:grant-active-01:github".into(),
            group_title: "Use password · GitHub Release Token".into(),
            requested_at: now_secs - 320,
            decided_at: Some(now_secs - 318),
            completed_at: Some(now_secs - 317),
            action: "Use password · HTTPS Bearer Token".into(),
            outcome: "Succeeded".into(),
            outcome_tone: "success".into(),
            identity: Some("codex-runner".into()),
            project: Some("KeeperWindows".into()),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            chat_id: Some("chat-991a".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-api".into()),
            group_name: Some("Production / Cloud APIs".into()),
            entry_id: Some("ent-github-pat".into()),
            entry_title: Some("GitHub Release Token".into()),
            destination: Some(
                "https://api.github.com/repos/example-org/example-app/releases".into(),
            ),
            decision: Some("Auto-approved by token scope".into()),
            detail: None,
            note: Some("Checking latest release tag before drafting M1 bundle.".into()),
            token_id: Some("grant-active-01".into()),
            scope: Some("https, https_results".into()),
            http_status: Some(200),
            workflow_step: None,
            edit_request_id: None,
            security_alert: None,
            autonomous: false,
        },
        ActivityRow {
            id: 104,
            group_key: "use:grant-active-01:github".into(),
            group_title: "Use password · GitHub Release Token".into(),
            requested_at: now_secs - 980,
            decided_at: Some(now_secs - 975),
            completed_at: Some(now_secs - 974),
            action: "Use password · HTTPS Bearer Token".into(),
            outcome: "Succeeded".into(),
            outcome_tone: "success".into(),
            identity: Some("codex-runner".into()),
            project: Some("KeeperWindows".into()),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            chat_id: Some("chat-991a".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-api".into()),
            group_name: Some("Production / Cloud APIs".into()),
            entry_id: Some("ent-github-pat".into()),
            entry_title: Some("GitHub Release Token".into()),
            destination: Some("https://api.github.com/repos/example-org/example-app".into()),
            decision: Some("Auto-approved by token scope".into()),
            detail: None,
            note: Some("Reading repository metadata.".into()),
            token_id: Some("grant-active-01".into()),
            scope: Some("https_results".into()),
            http_status: Some(200),
            workflow_step: None,
            edit_request_id: None,
            security_alert: None,
            autonomous: false,
        },
        ActivityRow {
            id: 103,
            group_key: "token:grant-active-01".into(),
            group_title: "Access token".into(),
            requested_at: now_secs - 14_400,
            decided_at: Some(now_secs - 14_385),
            completed_at: Some(now_secs - 14_385),
            action: "Approve token".into(),
            outcome: "Approved".into(),
            outcome_tone: "success".into(),
            identity: Some("codex-runner".into()),
            project: Some("KeeperWindows".into()),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            chat_id: Some("chat-991a".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-api".into()),
            group_name: Some("Production / Cloud APIs".into()),
            entry_id: Some("ent-github-pat".into()),
            entry_title: Some("GitHub Release Token".into()),
            destination: None,
            decision: Some("Owner mouse approval".into()),
            detail: None,
            note: Some("Granting scoped release verification token for 3 days.".into()),
            token_id: Some("grant-active-01".into()),
            scope: Some(
                "GitHub Release Token (https, https_results), Staging (update_entry)".into(),
            ),
            http_status: None,
            workflow_step: None,
            edit_request_id: None,
            security_alert: None,
            autonomous: false,
        },
        ActivityRow {
            id: 102,
            group_key: "token:grant-active-01".into(),
            group_title: "Access token".into(),
            requested_at: now_secs - 14_405,
            decided_at: None,
            completed_at: None,
            action: "Request token".into(),
            outcome: "Approved".into(),
            outcome_tone: "success".into(),
            identity: Some("codex-runner".into()),
            project: Some("KeeperWindows".into()),
            model: Some("gpt-6.2-sol".into()),
            chat: Some("Release Verification".into()),
            chat_id: Some("chat-991a".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: None,
            group_name: None,
            entry_id: None,
            entry_title: None,
            destination: None,
            decision: None,
            detail: None,
            note: Some("Need read/write release API access for KeeperWindows.".into()),
            token_id: Some("grant-active-01".into()),
            scope: None,
            http_status: None,
            workflow_step: None,
            edit_request_id: None,
            security_alert: None,
            autonomous: false,
        },
        ActivityRow {
            id: 101,
            group_key: "event:101".into(),
            group_title: "Run SSH Command".into(),
            requested_at: now_secs - 28_800,
            decided_at: Some(now_secs - 28_799),
            completed_at: Some(now_secs - 28_799),
            action: "Run SSH Command".into(),
            outcome: "Denied".into(),
            outcome_tone: "failure".into(),
            identity: Some("claude-code".into()),
            project: Some("Infra-Automation".into()),
            model: Some("claude-sonnet-5-5".into()),
            chat: Some("Mirror Sync Check".into()),
            chat_id: Some("chat-441b".into()),
            vault_id: Some("vault-work".into()),
            vault_name: Some("Work Vault".into()),
            group_id: Some("grp-ssh".into()),
            group_name: Some("Production / SSH & Bastion".into()),
            entry_id: Some("ent-bastion-ssh".into()),
            entry_title: Some("Bastion Host (Prod-01)".into()),
            destination: Some("ssh://bastion.prod.internal:22".into()),
            decision: Some("Denied by owner".into()),
            detail: Some("Host key verification requested unexpected fingerprint.".into()),
            note: Some("Checking remote Windows runner service status.".into()),
            token_id: Some("grant-stale-01".into()),
            scope: Some("ssh_exec".into()),
            http_status: None,
            workflow_step: None,
            edit_request_id: None,
            security_alert: None,
            autonomous: false,
        },
    ]
}

fn build_default_settings() -> AccessSettingsDto {
    let bundle = crate::setup::build_windows_client_setup(None, None, None);

    let mut settings = AccessSettingsDto {
        request_popups: true,
        agent_paused: false,
        review_usage: false,
        review_actions: vec![],
        review_results: true, // Starts OFF (`review_results: true`) per §1.5
        auto_approve_guest_actions: vec![],
        auto_approve_scoped_actions: vec![],
        token_auto_approval_acknowledged: false,
        auto_approve_tokens: false,
        auto_approve_token_changes: false,
        auto_approve_token_extensions: false,
        auto_approve_extended_lifespans: false,
        auto_approve_token_credential_uses: false,
        auto_approve_token_rotations: false,
        auto_approve_released_entry_restores: false,
        auto_approve_expanded_scoped_actions: false,
        auto_approve_unscoped_edits: false,
        auto_approve_tier2: false,
        auto_lock_idle_minutes: None,
        lock_on_sleep: false,
        allow_owner_prompts: true,
        autofill_totp: true,
        token_lifespan_days: DEFAULT_TOKEN_LIFESPAN_DAYS,
        retention_days: 30,
        start_on_startup: false,
        start_unlocked: true,
        unlock_on_desktop_unlock: false,
        resume_on_desktop_unlock: false,
        action_options: vec![],
        guest_options: vec![],
        scoped_options: vec![],
        token_danger_options: vec![],
        skill_path: bundle.paths.skill_path,
        mcp_command: bundle.paths.keeper_connect_exe,
        mcp_json_snippet: bundle.mcp_json_snippet,
        codex_toml_snippet: bundle.codex_toml_snippet,
        vscode_mcp_json_snippet: bundle.vscode_mcp_json_snippet,
        agent_clients: bundle.clients,
    };
    sync_option_metadata(&mut settings);
    settings
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn mock_vaults_entries_and_clipboard_never_leak_plaintext_secrets() {
        let svc = MockWorkspaceService::new();
        let vaults = svc.list_vaults().await.unwrap();
        assert_eq!(vaults.len(), 2);
        let work = vaults.iter().find(|v| v.id == "vault-work").unwrap();
        let recovery = vaults.iter().find(|v| v.id == "vault-recovery").unwrap();
        assert!(!work.locked);
        assert!(recovery.locked);

        let entries = svc
            .list_entries("vault-work", None, Some("github"))
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        let serialized = serde_json::to_string(&entries[0]).unwrap();
        assert!(!serialized.contains("ghp_MockToken987654321"));

        let detail = svc
            .get_entry_detail("vault-work", "ent-github-pat")
            .await
            .unwrap();
        let detail_json = serde_json::to_string(&detail).unwrap();
        assert!(!detail_json.contains("ghp_MockToken987654321"));
        assert!(detail.has_totp);

        let receipt = svc
            .copy_entry_password("vault-work", "ent-github-pat")
            .await
            .unwrap();
        assert_eq!(receipt.ttl_seconds, PASSWORD_CLIPBOARD_TTL_SECS);
        assert!(svc.has_clipboard_secret());

        svc.lock_vault("vault-work").await.unwrap();
        assert!(!svc.has_clipboard_secret());
    }

    #[tokio::test]
    async fn settings_danger_gate_resets_all_nine_switches_when_unchecked() {
        let svc = MockWorkspaceService::new();

        // Attempting to enable a danger switch without I Understand fails.
        let err = svc
            .update_settings(SettingsUpdateDto {
                toggle_token_danger: Some(("auto_approve_tokens".into(), true)),
                ..Default::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ServiceError::Validation(_)));

        // Acknowledge, enable multiple switches, then uncheck I Understand -> all 9 reset.
        svc.update_settings(SettingsUpdateDto {
            token_auto_approval_acknowledged: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();

        for key in TOKEN_DANGER_KEYS {
            svc.update_settings(SettingsUpdateDto {
                toggle_token_danger: Some((key.into(), true)),
                ..Default::default()
            })
            .await
            .unwrap();
        }

        let after_enable = svc.get_settings().await.unwrap();
        assert!(after_enable.auto_approve_tokens);
        assert!(after_enable.auto_approve_unscoped_edits);
        assert!(after_enable.review_results); // Starts OFF

        let after_reset = svc
            .update_settings(SettingsUpdateDto {
                token_auto_approval_acknowledged: Some(false),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(!after_reset.token_auto_approval_acknowledged);
        assert!(!after_reset.auto_approve_tokens);
        assert!(!after_reset.auto_approve_token_changes);
        assert!(!after_reset.auto_approve_token_extensions);
        assert!(!after_reset.auto_approve_extended_lifespans);
        assert!(!after_reset.auto_approve_token_credential_uses);
        assert!(!after_reset.auto_approve_token_rotations);
        assert!(!after_reset.auto_approve_released_entry_restores);
        assert!(!after_reset.auto_approve_expanded_scoped_actions);
        assert!(!after_reset.auto_approve_unscoped_edits);
    }

    #[tokio::test]
    async fn review_modal_requires_open_modal_and_mouse_origin() {
        let svc = MockWorkspaceService::new();
        let pending = svc.list_pending_reviews().await.unwrap();
        assert_eq!(pending.len(), 2);

        // Cannot submit before opening modal.
        let err = svc
            .submit_review_decision(ReviewDecisionInput {
                request_id: "grant:grant-pending-01".into(),
                decision: "approve".into(),
                pointer_origin: true,
                is_trusted: true,
                pointer_type: "mouse".into(),
                button: Some(0),
                selected_resource_ids: vec![],
                owner_password: None,
            })
            .await
            .unwrap_err();
        assert_eq!(
            err,
            ServiceError::Security(ReviewSecurityError::NoActiveModal)
        );

        svc.open_review_modal("grant:grant-pending-01")
            .await
            .unwrap();

        // Keyboard submission must fail.
        let kb_err = svc
            .submit_review_decision(ReviewDecisionInput {
                request_id: "grant:grant-pending-01".into(),
                decision: "approve".into(),
                pointer_origin: false,
                is_trusted: true,
                pointer_type: "".into(),
                button: None,
                selected_resource_ids: vec![],
                owner_password: None,
            })
            .await
            .unwrap_err();
        assert!(matches!(
            kb_err,
            ServiceError::Security(ReviewSecurityError::NonPointerOrigin(_))
        ));

        // Valid mouse click succeeds and activates the grant.
        let outcome = svc
            .submit_review_decision(ReviewDecisionInput {
                request_id: "grant:grant-pending-01".into(),
                decision: "approve".into(),
                pointer_origin: true,
                is_trusted: true,
                pointer_type: "mouse".into(),
                button: Some(0),
                selected_resource_ids: vec!["ent-bastion-ssh".into()],
                owner_password: None,
            })
            .await
            .unwrap();
        assert_eq!(outcome.validated.decision, ReviewDecisionKind::Approve);

        let grants = svc.list_grants(Some("antigravity")).await.unwrap();
        assert_eq!(grants[0].status, GrantStatus::Active);
    }
}
