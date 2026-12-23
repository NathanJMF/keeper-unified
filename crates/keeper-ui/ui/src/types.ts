export type ReviewKind =
  | "access_request"
  | "permission_change"
  | "extension_request"
  | "edit_request"
  | "usage_approval";

export type GrantStatus =
  | "pending"
  | "active"
  | "disabled"
  | "expired"
  | "removed"
  | "denied";

export type StartupUnlockStatus = "idle" | "retrying" | "unlocked" | "failed";

export interface VaultSummary {
  id: string;
  name: string;
  database_path: string;
  key_file_path: string | null;
  locked: boolean;
  has_saved_password: boolean;
  entry_count: number;
  group_count: number;
  recycle_bin_enabled: boolean;
  auto_unlock_on_startup?: boolean;
  autonomous_sandbox?: boolean;
  startup_unlock_status?: StartupUnlockStatus;
}

export interface GroupNode {
  id: string;
  vault_id: string;
  parent_id: string | null;
  name: string;
  path: string[];
  entry_count: number;
  children: GroupNode[];
}

export interface EntryRow {
  id: string;
  vault_id: string;
  group_id: string;
  group_path: string[];
  title: string;
  username: string;
  url: string;
  created_at: number | null;
  modified_at: number | null;
  has_password: boolean;
  has_totp: boolean;
}

export interface CredentialActionSummary {
  id: string;
  name: string;
  kind_label: string;
  destination: string;
  enabled: boolean;
}

export interface EntryDetail {
  id: string;
  vault_id: string;
  group_id: string;
  group_path: string[];
  title: string;
  username: string;
  url: string;
  notes: string;
  created_at: number | null;
  modified_at: number | null;
  has_password: boolean;
  has_totp: boolean;
  totp_remaining_seconds: number | null;
  custom_attribute_keys: string[];
  attachments: string[];
  actions: CredentialActionSummary[];
  agent_denied?: boolean;
  keeper_origins?: string[];
  keeper_tier?: string | null;
  keeper_env_map?: Record<string, string>;
}

export interface ScopeRow {
  id: string;
  vault_id: string;
  vault_name: string;
  vault_locked: boolean;
  target_kind: string;
  target_id: string;
  resource_path: string[];
  permissions: string[];
  uses: string[];
  origins: string[];
  edits: string[];
  credential_changed: boolean;
}

export interface GrantRow {
  id: string;
  status: GrantStatus;
  display_status: string;
  identity: string;
  project: string;
  model: string | null;
  chat: string | null;
  requested_at: number;
  last_used_at: number | null;
  expires_at: number | null;
  lifespan_label: string;
  expiring_soon: boolean;
  credential_changed: boolean;
  workflow_name: string | null;
  can_extend: boolean;
  pending_review_id: string | null;
  pending_review_kind: ReviewKind | null;
  scopes: ScopeRow[];
}

export interface ActivityRow {
  id: number;
  group_key: string;
  group_title: string;
  requested_at: number;
  decided_at: number | null;
  completed_at: number | null;
  action: string;
  outcome: string;
  outcome_tone: "success" | "failure" | "warning" | "accent" | "muted" | string;
  identity: string | null;
  project: string | null;
  model: string | null;
  chat: string | null;
  chat_id: string | null;
  vault_id: string | null;
  vault_name: string | null;
  group_id: string | null;
  group_name: string | null;
  entry_id: string | null;
  entry_title: string | null;
  destination: string | null;
  decision: string | null;
  detail: string | null;
  note: string | null;
  token_id: string | null;
  scope: string | null;
  http_status: number | null;
  workflow_step: string | null;
  edit_request_id: string | null;
  security_alert?: "exfil_blocked" | "redaction_triggered" | string | null;
  autonomous?: boolean;
}

export interface ActivityFilter {
  vault?: string;
  group?: string;
  key?: string;
  identity?: string;
  model?: string;
  chat?: string;
  action?: string;
  outcome?: string;
}

export interface ReviewCandidateDto {
  id: string;
  vault_id: string;
  vault_name: string;
  path: string[];
  username: string | null;
  url: string | null;
}

export interface ReviewPermissionDetailDto {
  title: string;
  detail: string | null;
}

export interface ReviewResourceDto {
  id: string;
  label: string;
  target_kind: string;
  selected_candidate_id: string | null;
  candidates: ReviewCandidateDto[];
  permissions: ReviewPermissionDetailDto[];
  requires_owner_review_notice: boolean;
}

export interface PermissionDiffDto {
  added: string[];
  removed: string[];
  changed: string[];
  unchanged: string[];
}

export interface ExtensionSummaryDto {
  current_lifespan: string;
  requested_days: number;
  new_expiration: string;
}

export interface EditFieldDiffDto {
  field_label: string;
  current_value: string | null;
  proposed_value: string;
}

export interface EditSummaryDto {
  operation_label: string;
  vault_name: string;
  target_path: string[];
  destination_path: string[] | null;
  requires_owner_password: boolean;
  password_generated: boolean;
  fields: EditFieldDiffDto[];
}

export interface UsageSummaryDto {
  action: string;
  destination: string;
  scope: string[];
  caption: string;
  trusts_certificate: boolean;
  write_once: boolean;
  ssh_operation: boolean;
  reuse_minutes: number | null;
  expires_in_seconds: number;
}

export interface PendingReviewItem {
  request_id: string;
  grant_id: string | null;
  kind: ReviewKind;
  title: string;
  subtitle: string | null;
  identity: string;
  project: string;
  model: string | null;
  chat: string | null;
  note: string | null;
  requested_at: number;
  expires_at_ms: number | null;
  approve_label: string;
  agent_paused: boolean;
  can_resume: boolean;
  locked_vaults: string[];
  resources: ReviewResourceDto[];
  diff: PermissionDiffDto | null;
  extension_summary: ExtensionSummaryDto | null;
  edit_summary: EditSummaryDto | null;
  usage_summary: UsageSummaryDto | null;
  technical_details: [string, string][];
}

export interface ReviewDecisionInput {
  request_id: string;
  decision: "approve" | "deny" | "resume_and_approve";
  pointer_origin: boolean;
  is_trusted: boolean;
  pointer_type: string;
  button?: number;
  selected_resource_ids: string[];
  owner_password?: string;
}

export interface ToggleOptionMeta {
  key: string;
  label: string;
  description: string | null;
  enabled: boolean;
  available: boolean;
}

export interface AgentClientSnippetDto {
  id?: string;
  key: string;
  label: string;
  skill_path: string;
  mcp_path: string | null;
  installed: boolean;
  configured?: boolean;
  skill_installed?: boolean;
  mcp_configured?: boolean;
}

export interface ClientIntegrationInstallResult {
  client_id: string;
  configured: boolean;
  skill_installed?: boolean;
  mcp_configured?: boolean;
  message: string;
}

export interface AccessSettingsDto {
  request_popups: boolean;
  agent_paused: boolean;
  review_usage: boolean;
  review_actions: string[];
  review_results: boolean;
  auto_approve_guest_actions: string[];
  auto_approve_scoped_actions: string[];
  token_auto_approval_acknowledged: boolean;
  auto_approve_tokens: boolean;
  auto_approve_token_changes: boolean;
  auto_approve_token_extensions: boolean;
  auto_approve_extended_lifespans: boolean;
  auto_approve_token_credential_uses: boolean;
  auto_approve_token_rotations: boolean;
  auto_approve_released_entry_restores: boolean;
  auto_approve_expanded_scoped_actions: boolean;
  auto_approve_unscoped_edits: boolean;
  auto_approve_tier2?: boolean;
  auto_lock_idle_minutes?: number | null;
  lock_on_sleep?: boolean;
  allow_owner_prompts?: boolean;
  autofill_totp?: boolean;
  token_lifespan_days: number;
  retention_days: number;
  start_on_startup: boolean;
  start_unlocked: boolean;
  unlock_on_desktop_unlock: boolean;
  resume_on_desktop_unlock: boolean;
  action_options: ToggleOptionMeta[];
  guest_options: ToggleOptionMeta[];
  scoped_options: ToggleOptionMeta[];
  token_danger_options: ToggleOptionMeta[];
  skill_path: string;
  mcp_command: string;
  mcp_json_snippet: string;
  codex_toml_snippet: string;
  vscode_mcp_json_snippet?: string;
  agent_clients: AgentClientSnippetDto[];
}

export interface SettingsUpdateDto {
  request_popups?: boolean;
  review_usage?: boolean;
  toggle_review_action?: [string, boolean];
  toggle_guest_action?: [string, boolean];
  toggle_scoped_action?: [string, boolean];
  token_auto_approval_acknowledged?: boolean;
  toggle_token_danger?: [string, boolean];
  auto_approve_tier2?: boolean;
  auto_lock_idle_minutes?: number | null;
  lock_on_sleep?: boolean;
  allow_owner_prompts?: boolean;
  autofill_totp?: boolean;
  token_lifespan_days?: number;
  retention_days?: number;
  start_on_startup?: boolean;
  start_unlocked?: boolean;
  unlock_on_desktop_unlock?: boolean;
  resume_on_desktop_unlock?: boolean;
}

export interface AgentStatusDto {
  agent_paused: boolean;
  broker_enabled: boolean;
  desktop_locked: boolean;
  session_lock_state?: "unlocked" | "locked" | "unknown" | "unavailable" | string;
  session_lock_unavailable?: boolean;
  idle_auto_lock_minutes?: number | null;
  auto_approve_enabled: boolean;
  pending_count: number;
  next_pending_count?: number;
  security_alert_count?: number;
  active_token_count: number;
  unlocked_vault_count: number;
  total_vault_count: number;
  clipboard_clear_in_secs: number | null;
  notice: string | null;
  tray_tooltip: string;
}

export interface RemotePromptSourceDto {
  pairing_label: string;
  peer_ip: string;
  transport: "tailscale" | "lan" | "loopback";
  reported_host: string;
  reported_agent: string;
}

export interface RemotePairingSummaryDto {
  id: string;
  label: string;
  created_at: string;
}

export interface RemoteReceiverStatusDto {
  enabled: boolean;
  running: boolean;
  paused: boolean;
  owner_label: string;
  bind_addr: string;
  advertise_host: string;
  port: number;
  allow_loopback: boolean;
  cert_sha256: string;
  pairings: RemotePairingSummaryDto[];
  last_error: string | null;
}

export interface CreatedRemotePairingDto {
  pairing: RemotePairingSummaryDto;
  pairing_uri: string;
}

export interface UpdateRemoteReceiverInput {
  enabled: boolean;
  owner_label: string;
  bind_addr: string;
  advertise_host?: string | null;
  allow_loopback?: boolean;
}

export interface PairedRemoteUserDto {
  alias: string;
  display_name: string;
  endpoint_url: string;
  cert_sha256: string;
  is_default: boolean;
  allow_loopback: boolean;
  created_at: string;
}

export interface AddPairedRemoteUserInput {
  pairing_uri?: string | null;
  alias?: string | null;
  display_name?: string | null;
  endpoint_url?: string | null;
  cert_sha256?: string | null;
  token?: string | null;
  set_default?: boolean;
  allow_loopback?: boolean;
}

export interface RemoteUserTestResultDto {
  alias: string;
  reachable: boolean;
  latency_ms: number | null;
  owner_label: string | null;
  pairing_label: string | null;
  remote_version: string | null;
  transport: string | null;
  error: string | null;
}

export type NextApprovalDecisionChoice =
  | "allow_once"
  | "allow_session"
  | "always_allow_rule"
  | "deny";

export interface NextPendingApprovalDto {
  request_id: string;
  tier: string;
  tier_group: "tier1" | "tier2" | "tier3" | "tier4" | string;
  tier_label: string;
  summary: string;
  rule_preview: string;
  can_always_allow: boolean;
  always_allow_blocked_reason: string | null;
  vault_id: string;
  entry_id: string;
  entry_title: string;
  origins: string[];
  executable_name: string | null;
  consumer_id?: string | null;
  status: string;
  expires_at_unix: number;
  remote_source?: RemotePromptSourceDto | null;
  remote_return_mode?: boolean;
}

export interface NextApprovalDecisionInput {
  request_id: string;
  decision: NextApprovalDecisionChoice;
  session_token?: string | null;
  session_ttl_secs?: number | null;
  interaction_type?: "mouse" | "keyboard" | string;
  settle_elapsed_ms?: number;
  is_trusted?: boolean;
}

export interface NextApprovalDecisionOutcome {
  request_id: string;
  decision: NextApprovalDecisionChoice;
  decided: boolean;
  status: AgentStatusDto;
  message: string;
}

export interface SavedRuleDto {
  id: string;
  vault_uuid: string;
  entry_uuid: string;
  entry_title: string;
  tier: string;
  tier_group: "tier1" | "tier2" | "tier3" | "tier4" | string;
  tier_label: string;
  origins: string[];
  executable_name: string | null;
  consumer_id?: string | null;
  created_at: number;
  enabled: boolean;
  summary: string;
}

export interface TrustedUiInteraction {
  interaction_type?: "pointer" | "keyboard" | "mouse" | string;
  settle_elapsed_ms?: number;
  is_trusted?: boolean;
}

export type ConsumerScope = "all_vaults" | "autonomous_only";

export interface PairedConsumer {
  consumer_id: string;
  allowed_exe_path: string;
  created_at: number;
  scope?: ConsumerScope;
}

export interface PairConsumerResponse {
  consumer_id: string;
  consumer_secret: string;
  allowed_exe_path: string;
  created_at: number;
  scope?: ConsumerScope;
}

export interface ClipboardCopyReceipt {
  vault_id: string;
  entry_id: string;
  kind: string;
  ttl_seconds: number;
  message: string;
}

export interface ReviewDecisionOutcome {
  validated: {
    request_id: string;
    kind: ReviewKind;
    decision: "approve" | "deny" | "resume_and_approve";
    selected_resource_ids: string[];
    validated_at_ms: number;
  };
  status: AgentStatusDto;
  message: string;
}

export interface CreateEntryInput {
  vault_id: string;
  group_id: string;
  title: string;
  username: string;
  url: string;
  notes: string;
  password?: string | null;
  generate_password: boolean;
  agent_denied?: boolean | null;
  keeper_origins?: string[] | null;
  keeper_tier?: string | null;
  keeper_env_map?: Record<string, string> | null;
}

export interface UpdateEntryInput {
  vault_id: string;
  entry_id: string;
  group_id?: string | null;
  title?: string | null;
  username?: string | null;
  url?: string | null;
  notes?: string | null;
  password?: string | null;
  generate_password: boolean;
  agent_denied?: boolean | null;
  keeper_origins?: string[] | null;
  keeper_tier?: string | null;
  keeper_env_map?: Record<string, string> | null;
}

export interface MoveEntryToVaultInput {
  source_vault_id: string;
  entry_id: string;
  target_vault_id: string;
  target_group_id?: string | null;
  copy_only?: boolean;
  interaction?: TrustedUiInteraction | null;
}

export interface MoveEntryOutcome {
  entry: EntryDetail;
  source_vault_id: string;
  target_vault_id: string;
  copied: boolean;
  source_deleted: boolean;
  message: string;
}

export interface CreateGroupInput {
  vault_id: string;
  parent_id?: string | null;
  name: string;
}

export type UpdateStatus =
  | "up_to_date"
  | "update_available"
  | "ahead_of_release"
  | { check_skipped: { reason: string } };

export interface UpdateCheckOutcome {
  current_version: string;
  latest_version: string | null;
  status: UpdateStatus;
  repository_url: string;
  release_url: string;
  checked_at: number;
  non_destructive: boolean;
  notes: string;
  msi_download_url?: string | null;
  msi_sha256?: string | null;
}

export interface UpdateApplyOutcome {
  started: boolean;
  downloaded_path: string;
  sha256: string;
  message: string;
}

export type OwnerPromptKind = "vault_credential" | "ephemeral_secret";

export type EphemeralSecretKind = "otp" | "password" | "token";

export interface OwnerPromptVaultCredentialSpec {
  group_path: string;
  url: string | null;
  fields: string[];
  preferred_vault_id: string | null;
}

export interface OwnerPromptEphemeralSpec {
  secret_kind: EphemeralSecretKind;
  ttl_sec: number;
  consumer_id: string | null;
}

export interface OwnerPromptDto {
  id: string;
  kind: OwnerPromptKind;
  title: string;
  reason: string;
  caller_label: string;
  allowed_origins: string[];
  created_at_epoch_ms: number;
  expires_at_epoch_ms: number;
  remaining_sec: number;
  vault_credential: OwnerPromptVaultCredentialSpec | null;
  ephemeral: OwnerPromptEphemeralSpec | null;
  remote_source?: RemotePromptSourceDto | null;
  remote_return_mode?: boolean;
}

export interface OwnerPromptVaultSummary {
  id: string;
  name: string;
  locked: boolean;
}

export interface OwnerPromptsSnapshotDto {
  prompts: OwnerPromptDto[];
  vaults: OwnerPromptVaultSummary[];
  paused: boolean;
}

export type OwnerPromptsListDto = OwnerPromptsSnapshotDto;

export type SubmitOwnerPromptPayload =
  | {
      vault_id: string;
      values: Record<string, string>;
    }
  | {
      secret: string;
    };

export type SubmitRemoteOwnerPromptPayload =
  | {
      values: Record<string, string>;
    }
  | {
      secret: string;
    };

export interface DenyOwnerPromptPayload {
  reason: string;
}
