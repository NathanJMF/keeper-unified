import { invoke } from "@tauri-apps/api/core";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import type {
  AccessSettingsDto,
  ActivityFilter,
  ActivityRow,
  AddPairedRemoteUserInput,
  AgentStatusDto,
  ClientIntegrationInstallResult,
  ClipboardCopyReceipt,
  CreatedRemotePairingDto,
  CreateEntryInput,
  CreateGroupInput,
  DenyOwnerPromptPayload,
  EntryDetail,
  EntryRow,
  GrantRow,
  GrantStatus,
  GroupNode,
  MoveEntryOutcome,
  MoveEntryToVaultInput,
  NextApprovalDecisionInput,
  NextApprovalDecisionOutcome,
  NextPendingApprovalDto,
  OwnerPromptsSnapshotDto,
  PairConsumerResponse,
  PairedConsumer,
  PairedRemoteUserDto,
  PendingReviewItem,
  RemoteReceiverStatusDto,
  RemoteUserTestResultDto,
  ReviewDecisionInput,
  ReviewDecisionOutcome,
  SavedRuleDto,
  SettingsUpdateDto,
  SubmitOwnerPromptPayload,
  SubmitRemoteOwnerPromptPayload,
  TrustedUiInteraction,
  UpdateApplyOutcome,
  UpdateCheckOutcome,
  UpdateEntryInput,
  UpdateRemoteReceiverInput,
  VaultSummary,
} from "../types";
import type { BrowserMockBackend } from "./mockBackend";

export function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

let devMockPromise: Promise<BrowserMockBackend> | null = null;

async function getDevMock(): Promise<BrowserMockBackend> {
  if (!import.meta.env.DEV) {
    throw new Error("Keeper desktop runtime is required in production builds.");
  }
  if (!devMockPromise) {
    devMockPromise = import("./mockBackend").then((mod) => new mod.BrowserMockBackend());
  }
  return devMockPromise;
}

async function callBackend<T>(
  tauriCall: () => Promise<T>,
  devFallback: (mock: BrowserMockBackend) => Promise<T>,
): Promise<T> {
  if (isTauriRuntime()) {
    return tauriCall();
  }
  const mock = await getDevMock();
  return devFallback(mock);
}

export const workspaceApi = {
  getStatus: (): Promise<AgentStatusDto> =>
    callBackend(
      () => invoke("get_status"),
      (mock) => mock.getStatus(),
    ),
  listVaults: (): Promise<VaultSummary[]> =>
    callBackend(
      () => invoke("list_vaults"),
      (mock) => mock.listVaults(),
    ),
  listGroups: (vaultId: string): Promise<GroupNode[]> =>
    callBackend(
      () => invoke("list_groups", { vaultId }),
      (mock) => mock.listGroups(vaultId),
    ),
  listEntries: (vaultId: string, groupId?: string, query?: string): Promise<EntryRow[]> =>
    callBackend(
      () => invoke("list_entries", { vaultId, groupId: groupId ?? null, query: query ?? null }),
      (mock) => mock.listEntries(vaultId, groupId, query),
    ),
  getEntryDetail: (vaultId: string, entryId: string): Promise<EntryDetail> =>
    callBackend(
      () => invoke("get_entry_detail", { vaultId, entryId }),
      (mock) => mock.getEntryDetail(vaultId, entryId),
    ),
  copyEntryPassword: (vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> =>
    callBackend(
      () => invoke("copy_entry_password", { vaultId, entryId }),
      (mock) => mock.copyEntryPassword(vaultId, entryId),
    ),
  copyEntryTotp: (vaultId: string, entryId: string): Promise<ClipboardCopyReceipt> =>
    callBackend(
      () => invoke("copy_entry_totp", { vaultId, entryId }),
      (mock) => mock.copyEntryTotp(vaultId, entryId),
    ),
  copyProtectedSecret: (secret: string): Promise<ClipboardCopyReceipt> =>
    callBackend(
      () => invoke("copy_protected_secret", { secret }),
      (mock) => mock.copyProtectedSecret(secret),
    ),
  unlockVault: (vaultId: string, password: string | null, remember: boolean): Promise<VaultSummary> =>
    callBackend(
      () => invoke("unlock_vault", { vaultId, password, remember }),
      (mock) => mock.unlockVault(vaultId, password, remember),
    ),
  lockVault: (vaultId: string): Promise<VaultSummary> =>
    callBackend(
      () => invoke("lock_vault", { vaultId }),
      (mock) => mock.lockVault(vaultId),
    ),
  forgetSavedPassword: (vaultId: string): Promise<VaultSummary> =>
    callBackend(
      () => invoke("forget_saved_password", { vaultId }),
      (mock) => mock.forgetSavedPassword(vaultId),
    ),
  setVaultAutoUnlock: (vaultId: string, enabled: boolean): Promise<VaultSummary> =>
    callBackend(
      () => invoke("set_vault_auto_unlock", { vaultId, enabled }),
      (mock) => mock.setVaultAutoUnlock(vaultId, enabled),
    ),
  setVaultAutonomousMode: (
    vaultId: string,
    enabled: boolean,
    password?: string | null,
    interaction?: TrustedUiInteraction | null,
  ): Promise<VaultSummary> =>
    callBackend(
      () =>
        invoke("set_vault_autonomous_mode", {
          vaultId,
          enabled,
          password: password ?? null,
          interaction: interaction ?? null,
        }),
      (mock) =>
        mock.setVaultAutonomousMode(vaultId, enabled, password ?? null, interaction ?? null),
    ),
  pairConsumer: (
    vaultId: string,
    password: string,
    consumerId: string,
    allowedExePath: string,
    interaction?: TrustedUiInteraction | null,
  ): Promise<PairConsumerResponse> =>
    callBackend(
      () =>
        invoke("pair_consumer", {
          vaultId,
          password,
          consumerId,
          allowedExePath,
          interaction: interaction ?? null,
        }),
      (mock) =>
        mock.pairConsumer(
          vaultId,
          password,
          consumerId,
          allowedExePath,
          interaction ?? null,
        ),
    ),
  listConsumers: (): Promise<PairedConsumer[]> =>
    callBackend(
      () => invoke("list_consumers"),
      (mock) => mock.listConsumers(),
    ),
  revokeConsumer: (
    consumerId: string,
    interaction?: TrustedUiInteraction | null,
  ): Promise<boolean> =>
    callBackend(
      () =>
        invoke("revoke_consumer", {
          consumerId,
          interaction: interaction ?? null,
        }),
      (mock) => mock.revokeConsumer(consumerId, interaction ?? null),
    ),
  lockAllVaults: (): Promise<void> =>
    callBackend(
      () => invoke("lock_all_vaults"),
      (mock) => mock.lockAllVaults(),
    ),
  unlockAllVaults: (): Promise<VaultSummary[]> =>
    callBackend(
      () => invoke("unlock_all_vaults"),
      (mock) => mock.unlockAllVaults(),
    ),
  addVault: (
    name: string | null,
    databasePath: string,
    keyFilePath: string | null,
  ): Promise<VaultSummary> =>
    callBackend(
      () => invoke("add_vault", { name, databasePath, keyFilePath }),
      (mock) => mock.addVault(name, databasePath, keyFilePath),
    ),
  removeVault: (vaultId: string): Promise<void> =>
    callBackend(
      () => invoke("remove_vault", { vaultId }),
      (mock) => mock.removeVault(vaultId),
    ),
  createEntry: (input: CreateEntryInput): Promise<EntryDetail> =>
    callBackend(
      () => invoke("create_entry", { input }),
      (mock) => mock.createEntry(input),
    ),
  updateEntry: (input: UpdateEntryInput): Promise<EntryDetail> =>
    callBackend(
      () => invoke("update_entry", { input }),
      (mock) => mock.updateEntry(input),
    ),
  deleteEntry: (vaultId: string, entryId: string): Promise<void> =>
    callBackend(
      () => invoke("delete_entry", { vaultId, entryId }),
      (mock) => mock.deleteEntry(vaultId, entryId),
    ),
  moveEntryToVault: (input: MoveEntryToVaultInput): Promise<MoveEntryOutcome> =>
    callBackend(
      () => invoke("move_entry_to_vault", { input }),
      (mock) => mock.moveEntryToVault(input),
    ),
  createGroup: (input: CreateGroupInput): Promise<GroupNode> =>
    callBackend(
      () => invoke("create_group", { input }),
      (mock) => mock.createGroup(input),
    ),
  deleteGroup: (vaultId: string, groupId: string): Promise<void> =>
    callBackend(
      () => invoke("delete_group", { vaultId, groupId }),
      (mock) => mock.deleteGroup(vaultId, groupId),
    ),
  checkForUpdates: (): Promise<UpdateCheckOutcome> =>
    callBackend(
      () => invoke("check_for_updates"),
      (mock) => mock.checkForUpdates(),
    ),
  applyUpdate: (
    downloadUrl: string,
    expectedSha256?: string | null,
  ): Promise<UpdateApplyOutcome> =>
    callBackend(
      () =>
        invoke("apply_update", {
          downloadUrl,
          expectedSha256: expectedSha256 ?? null,
        }),
      (mock) => mock.applyUpdate(downloadUrl, expectedSha256 ?? null),
    ),
  pickFile: (
    title?: string,
    filterName?: string,
    filterPattern?: string,
  ): Promise<string | null> =>
    isTauriRuntime()
      ? invoke("pick_file", {
          title: title ?? null,
          filterName: filterName ?? null,
          filterPattern: filterPattern ?? null,
        })
      : Promise.resolve(null),
  setAgentPaused: (paused: boolean): Promise<AgentStatusDto> =>
    callBackend(
      () => invoke("set_agent_paused", { paused }),
      (mock) => mock.setAgentPaused(paused),
    ),
  listGrants: (query?: string): Promise<GrantRow[]> =>
    callBackend(
      () => invoke("list_grants", { query: query ?? null }),
      (mock) => mock.listGrants(query),
    ),
  extendGrant: (grantId: string, days?: number): Promise<GrantRow> =>
    callBackend(
      () => invoke("extend_grant", { grantId, days: days ?? null }),
      (mock) => mock.extendGrant(grantId, days),
    ),
  setGrantStatus: (grantId: string, status: GrantStatus): Promise<GrantRow> =>
    callBackend(
      () => invoke("set_grant_status", { grantId, status }),
      (mock) => mock.setGrantStatus(grantId, status),
    ),
  reapproveGrantCredentials: (grantId: string): Promise<GrantRow> =>
    callBackend(
      () => invoke("reapprove_grant_credentials", { grantId }),
      (mock) => mock.reapproveGrantCredentials(grantId),
    ),
  listActivity: (filter: ActivityFilter): Promise<ActivityRow[]> =>
    callBackend(
      () => invoke("list_activity", { filter }),
      (mock) => mock.listActivity(filter),
    ),
  listPendingReviews: (): Promise<PendingReviewItem[]> =>
    callBackend(
      () => invoke("list_pending_reviews"),
      (mock) => mock.listPendingReviews(),
    ),
  listPendingNextApprovals: (): Promise<NextPendingApprovalDto[]> =>
    callBackend(
      () => invoke("list_pending_next_approvals"),
      (mock) => mock.listPendingNextApprovals(),
    ),
  listPendingOwnerPrompts: (): Promise<OwnerPromptsSnapshotDto> =>
    callBackend(
      () => invoke("list_pending_owner_prompts"),
      (mock) => mock.listPendingOwnerPrompts(),
    ),
  submitOwnerPrompt: (
    promptId: string,
    payload: SubmitOwnerPromptPayload,
  ): Promise<void> =>
    callBackend(
      () => invoke("submit_owner_prompt", { promptId, payload }),
      (mock) => mock.submitOwnerPrompt(promptId, payload),
    ),
  submitRemoteOwnerPrompt: (
    promptId: string,
    payload: SubmitRemoteOwnerPromptPayload,
  ): Promise<void> =>
    callBackend(
      () => invoke("submit_remote_owner_prompt", { promptId, payload }),
      (mock) => mock.submitRemoteOwnerPrompt(promptId, payload),
    ),
  denyOwnerPrompt: (
    promptId: string,
    reason: string = "Declined by owner",
  ): Promise<void> => {
    const payload: DenyOwnerPromptPayload = { reason };
    return callBackend(
      () => invoke("deny_owner_prompt", { promptId, payload }),
      (mock) => mock.denyOwnerPrompt(promptId, payload),
    );
  },
  generateOwnerPassword: (): Promise<string> =>
    callBackend(
      () => invoke("generate_owner_password"),
      (mock) => mock.generateOwnerPassword(),
    ),
  closeOwnerPromptWindow: (): Promise<void> =>
    callBackend(
      () => invoke("close_owner_prompt_window"),
      (mock) => mock.closeOwnerPromptWindow(),
    ),
  getRemoteReceiverStatus: (): Promise<RemoteReceiverStatusDto> =>
    callBackend(
      () => invoke("get_remote_receiver_status"),
      (mock) => mock.getRemoteReceiverStatus(),
    ),
  updateRemoteReceiver: (
    input: UpdateRemoteReceiverInput,
  ): Promise<RemoteReceiverStatusDto> =>
    callBackend(
      () => invoke("update_remote_receiver", { input }),
      (mock) => mock.updateRemoteReceiver(input),
    ),
  createRemoteReceiverPairing: (
    label: string,
  ): Promise<CreatedRemotePairingDto> =>
    callBackend(
      () => invoke("create_remote_receiver_pairing", { label }),
      (mock) => mock.createRemoteReceiverPairing(label),
    ),
  copyPairingUriProtected: (uri: string): Promise<void> =>
    callBackend(
      () => invoke("copy_pairing_uri_protected", { uri }),
      (mock) => mock.copyPairingUriProtected(uri),
    ),
  revokeRemoteReceiverPairing: (
    id: string,
  ): Promise<RemoteReceiverStatusDto> =>
    callBackend(
      () => invoke("revoke_remote_receiver_pairing", { id }),
      (mock) => mock.revokeRemoteReceiverPairing(id),
    ),
  listRemoteUsers: (): Promise<PairedRemoteUserDto[]> =>
    callBackend(
      () => invoke("list_remote_users"),
      (mock) => mock.listRemoteUsers(),
    ),
  addRemoteUser: (
    input: AddPairedRemoteUserInput,
  ): Promise<PairedRemoteUserDto> =>
    callBackend(
      () => invoke("add_remote_user", { input }),
      (mock) => mock.addRemoteUser(input),
    ),
  removeRemoteUser: (alias: string): Promise<void> =>
    callBackend(
      () => invoke("remove_remote_user", { alias }),
      (mock) => mock.removeRemoteUser(alias),
    ),
  setDefaultRemoteUser: (alias: string | null): Promise<void> =>
    callBackend(
      () => invoke("set_default_remote_user", { alias }),
      (mock) => mock.setDefaultRemoteUser(alias),
    ),
  testRemoteUser: (alias: string): Promise<RemoteUserTestResultDto> =>
    callBackend(
      () => invoke("test_remote_user", { alias }),
      (mock) => mock.testRemoteUser(alias),
    ),
  decideNextApproval: (input: NextApprovalDecisionInput): Promise<NextApprovalDecisionOutcome> =>
    callBackend(
      () => invoke("decide_next_approval", { input }),
      (mock) => mock.decideNextApproval(input),
    ),
  listSavedRules: (): Promise<SavedRuleDto[]> =>
    callBackend(
      () => invoke("list_saved_rules"),
      (mock) => mock.listSavedRules(),
    ),
  setSavedRuleEnabled: (ruleId: string, enabled: boolean): Promise<SavedRuleDto> =>
    callBackend(
      () => invoke("set_saved_rule_enabled", { ruleId, enabled }),
      (mock) => mock.setSavedRuleEnabled(ruleId, enabled),
    ),
  revokeSavedRule: (ruleId: string): Promise<boolean> =>
    callBackend(
      () => invoke("revoke_saved_rule", { ruleId }),
      (mock) => mock.revokeSavedRule(ruleId),
    ),
  listSecurityAlerts: (limit?: number): Promise<ActivityRow[]> =>
    callBackend(
      () => invoke("list_security_alerts", { limit: limit ?? null }),
      (mock) => mock.listSecurityAlerts(limit),
    ),
  setAutoApproveTier2: (enabled: boolean): Promise<AccessSettingsDto> =>
    callBackend(
      () => invoke("set_auto_approve_tier2", { enabled }),
      (mock) => mock.setAutoApproveTier2(enabled),
    ),
  openReviewModal: (requestId: string): Promise<PendingReviewItem> =>
    callBackend(
      () => invoke("open_review_modal", { requestId }),
      (mock) => mock.openReviewModal(requestId),
    ),
  submitReviewDecision: (input: ReviewDecisionInput): Promise<ReviewDecisionOutcome> =>
    callBackend(
      () => invoke("submit_review_decision", { input }),
      (mock) => mock.submitReviewDecision(input),
    ),
  closeReviewModal: (): Promise<void> =>
    callBackend(
      () => invoke("close_review_modal"),
      (mock) => mock.closeReviewModal(),
    ),
  getSettings: (): Promise<AccessSettingsDto> =>
    callBackend(
      () => invoke("get_settings"),
      (mock) => mock.getSettings(),
    ),
  updateSettings: (patch: SettingsUpdateDto): Promise<AccessSettingsDto> =>
    callBackend(
      () => invoke("update_settings", { patch }),
      (mock) => mock.updateSettings(patch),
    ),
  installClientIntegration: (clientId: string): Promise<ClientIntegrationInstallResult> =>
    callBackend(
      () => invoke("install_client_integration", { clientId }),
      (mock) => mock.installClientIntegration(clientId),
    ),
  listenEvent: async <T>(event: string, cb: (payload: T) => void): Promise<UnlistenFn> => {
    if (!isTauriRuntime()) {
      return () => {};
    }
    return listen<T>(event, (e) => cb(e.payload));
  },
};
