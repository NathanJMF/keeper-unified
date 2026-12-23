import React, { useEffect, useMemo, useState } from "react";
import type {
  AccessSettingsDto,
  AddPairedRemoteUserInput,
  AgentClientSnippetDto,
  ClientIntegrationInstallResult,
  CreatedRemotePairingDto,
  PairConsumerResponse,
  PairedConsumer,
  PairedRemoteUserDto,
  RemoteReceiverStatusDto,
  RemoteUserTestResultDto,
  SettingsUpdateDto,
  TrustedUiInteraction,
  UpdateApplyOutcome,
  UpdateCheckOutcome,
  UpdateRemoteReceiverInput,
  VaultSummary,
} from "../types";
import { AutonomousModeModal } from "./AutonomousModeModal";
import {
  BellIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ClipboardIcon,
  CloseIcon,
  CopyIcon,
  GlobeRemoteIcon,
  LockIcon,
  PlusIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TrashIcon,
  VaultUnlockedIcon,
} from "./Icons";
import { PairedConsumersPanel } from "./PairedConsumersPanel";

export type SettingsGroupId =
  | "autonomous-mode"
  | "vaults-startup"
  | "popups"
  | "optional-locking"
  | "network-pairing";

export interface SettingsModalProps {
  settings: AccessSettingsDto;
  vaults: VaultSummary[];
  consumers?: PairedConsumer[];
  remoteReceiver?: RemoteReceiverStatusDto | null;
  remoteUsers?: PairedRemoteUserDto[];
  sessionLockUnavailable?: boolean;
  idleAutoLockMinutes?: number | null;
  defaultExpandedGroups?: SettingsGroupId[];
  onClose: () => void;
  onUpdateSettings: (patch: SettingsUpdateDto) => Promise<void>;
  onSetAutoApproveTier2?: (enabled: boolean) => Promise<void>;
  onLockVault: (vaultId: string) => Promise<void>;
  onUnlockVault: (vaultId: string) => Promise<void>;
  onForgetSavedPassword?: (vaultId: string) => Promise<void>;
  onSetVaultAutoUnlock?: (vaultId: string, enabled: boolean) => Promise<void>;
  onSetVaultAutonomousMode?: (
    vaultId: string,
    enabled: boolean,
    password?: string | null,
    interaction?: TrustedUiInteraction | null,
  ) => Promise<void>;
  onPairConsumer?: (
    vaultId: string,
    password: string,
    consumerId: string,
    allowedExePath: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<PairConsumerResponse>;
  onRevokeConsumer?: (
    consumerId: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<boolean | void>;
  onPickExeFile?: () => Promise<string | null>;
  onAddVault: () => void;
  onRemoveVault: (vaultId: string) => Promise<void>;
  onInstallClientIntegration?: (clientId: string) => Promise<ClientIntegrationInstallResult>;
  onCheckForUpdates?: () => Promise<UpdateCheckOutcome>;
  onApplyUpdate?: (
    downloadUrl: string,
    expectedSha256?: string | null,
  ) => Promise<UpdateApplyOutcome>;
  onUpdateRemoteReceiver?: (
    input: UpdateRemoteReceiverInput,
  ) => Promise<RemoteReceiverStatusDto>;
  onCreateRemotePairing?: (label: string) => Promise<CreatedRemotePairingDto>;
  onCopyPairingUri?: (uri: string) => Promise<void>;
  onRevokeRemotePairing?: (id: string) => Promise<RemoteReceiverStatusDto>;
  onAddRemoteUser?: (input: AddPairedRemoteUserInput) => Promise<PairedRemoteUserDto>;
  onRemoveRemoteUser?: (alias: string) => Promise<void>;
  onSetDefaultRemoteUser?: (alias: string | null) => Promise<void>;
  onTestRemoteUser?: (alias: string) => Promise<RemoteUserTestResultDto>;
}

export function resolveClientBadge(client: AgentClientSnippetDto): {
  label: "Configured" | "Detected" | "Not Detected";
  tone: "success" | "warning" | "muted";
} {
  if (client.configured === true) {
    return { label: "Configured", tone: "success" };
  }
  if (client.installed) {
    return { label: "Detected", tone: "warning" };
  }
  return { label: "Not Detected", tone: "muted" };
}

function computeTriState(values: boolean[]): {
  aria: "true" | "mixed" | "false";
  badgeClass: "all-on" | "mixed" | "all-off";
  label: string;
} {
  const total = values.length;
  const enabledCount = values.filter(Boolean).length;
  if (enabledCount === 0) return { aria: "false", badgeClass: "all-off", label: "Off" };
  if (enabledCount === total)
    return { aria: "true", badgeClass: "all-on", label: `All ${total} on` };
  return { aria: "mixed", badgeClass: "mixed", label: `${enabledCount} of ${total} on` };
}

function shortFingerprint(sha256: string): string {
  const clean = sha256.trim();
  if (clean.length <= 16) return clean;
  return `${clean.slice(0, 8)}…${clean.slice(-8)}`;
}

function isWildcardBind(bindAddr: string): boolean {
  const trimmed = bindAddr.trim();
  return (
    trimmed.startsWith("0.0.0.0") ||
    trimmed.startsWith("[::]") ||
    trimmed === "::" ||
    trimmed.startsWith(":::")
  );
}

interface PrimaryAutoActionDef {
  id: string;
  actionKey: string;
  title: string;
  desc: string;
}

const PRIMARY_AUTONOMOUS_ACTIONS: PrimaryAutoActionDef[] = [
  {
    id: "am-search",
    actionKey: "list_entries",
    title: "Read-only secret search",
    desc: "Lets agents discover matching entry names without seeing any passwords or tokens.",
  },
  {
    id: "am-https",
    actionKey: "use_https",
    title: "HTTPS API requests",
    desc: "Authenticates API calls through Keeper while keeping secrets completely hidden.",
  },
  {
    id: "am-proxy",
    actionKey: "use_networked_command",
    title: "CLI proxy runs",
    desc: "Signs into Git and developer CLIs through Keeper's origin-locked placeholder proxy.",
  },
  {
    id: "am-fish",
    actionKey: "use_browser",
    title: "Fish browser autofill",
    desc: "Fills website logins in Fish browser on matching domains without exposing passwords.",
  },
  {
    id: "am-ssh",
    actionKey: "use_ssh",
    title: "SSH & SFTP commands",
    desc: "Connects to pinned servers with verified host keys without asking each time.",
  },
];

export const SettingsModal: React.FC<SettingsModalProps> = ({
  settings,
  vaults,
  consumers = [],
  remoteReceiver = null,
  remoteUsers = [],
  sessionLockUnavailable = false,
  idleAutoLockMinutes = null,
  defaultExpandedGroups = ["autonomous-mode", "optional-locking"],
  onClose,
  onUpdateSettings,
  onSetAutoApproveTier2,
  onLockVault,
  onUnlockVault,
  onForgetSavedPassword,
  onSetVaultAutoUnlock,
  onSetVaultAutonomousMode,
  onPairConsumer,
  onRevokeConsumer,
  onPickExeFile,
  onAddVault,
  onRemoveVault,
  onInstallClientIntegration,
  onCheckForUpdates,
  onApplyUpdate,
  onUpdateRemoteReceiver,
  onCreateRemotePairing,
  onCopyPairingUri,
  onRevokeRemotePairing,
  onAddRemoteUser,
  onRemoveRemoteUser,
  onSetDefaultRemoteUser,
  onTestRemoteUser,
}) => {
  const [expandedGroups, setExpandedGroups] = useState<Set<SettingsGroupId>>(
    () => new Set<SettingsGroupId>(defaultExpandedGroups),
  );
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [confirmRemoveVault, setConfirmRemoveVault] = useState<VaultSummary | null>(null);
  const [confirmAutonomousVault, setConfirmAutonomousVault] = useState<VaultSummary | null>(null);
  const [installingClientId, setInstallingClientId] = useState<string | null>(null);
  const [clientStatusById, setClientStatusById] = useState<
    Record<string, { ok: boolean; message: string }>
  >({});
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [updateCheckResult, setUpdateCheckResult] = useState<UpdateCheckOutcome | null>(null);
  const [applyingUpdate, setApplyingUpdate] = useState(false);
  const [updateApplyResult, setUpdateApplyResult] = useState<UpdateApplyOutcome | null>(null);

  // Remote Receiver local form state
  const [receiverOwnerLabel, setReceiverOwnerLabel] = useState(
    remoteReceiver?.owner_label ?? "alice",
  );
  const [receiverBindAddr, setReceiverBindAddr] = useState(
    remoteReceiver?.bind_addr ?? "192.168.50.10:49321",
  );
  const [receiverAdvertiseHost, setReceiverAdvertiseHost] = useState(
    remoteReceiver?.advertise_host ?? "192.168.50.10",
  );

  useEffect(() => {
    if (!remoteReceiver) return;
    setReceiverOwnerLabel(remoteReceiver.owner_label);
    setReceiverBindAddr(remoteReceiver.bind_addr);
    setReceiverAdvertiseHost(remoteReceiver.advertise_host);
    // Sync only when backend field values change, not on every polled object reference.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [remoteReceiver?.owner_label, remoteReceiver?.bind_addr, remoteReceiver?.advertise_host]);
  const [receiverBusy, setReceiverBusy] = useState(false);
  const [newPairingLabel, setNewPairingLabel] = useState("");
  const [createdPairing, setCreatedPairing] = useState<CreatedRemotePairingDto | null>(null);
  const [pairingCopied, setPairingCopied] = useState(false);
  const [pairingBusy, setPairingBusy] = useState(false);

  // Paired Remote Users local form state
  const [addUserMode, setAddUserMode] = useState<"uri" | "manual">("uri");
  const [addUserUri, setAddUserUri] = useState("");
  const [addUserAlias, setAddUserAlias] = useState("");
  const [addUserDisplayName, setAddUserDisplayName] = useState("");
  const [addUserEndpoint, setAddUserEndpoint] = useState("");
  const [addUserPin, setAddUserPin] = useState("");
  const [addUserToken, setAddUserToken] = useState("");
  const [addUserDefault, setAddUserDefault] = useState(true);
  const [addUserBusy, setAddUserBusy] = useState(false);
  const [testResultsByAlias, setTestResultsByAlias] = useState<
    Record<string, RemoteUserTestResultDto>
  >({});
  const [testingAlias, setTestingAlias] = useState<string | null>(null);

  const toggleGroup = (id: SettingsGroupId) => {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const applyPatch = async (patch: SettingsUpdateDto) => {
    setErrorMsg(null);
    try {
      await onUpdateSettings(patch);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const isActionEnabled = (key: string): boolean => {
    if (settings.review_usage) return false;
    const found = settings.action_options.find((o) => o.key === key);
    if (found) return found.enabled;
    return !settings.review_actions.includes(key);
  };

  // Group 1: Autonomous Mode tri-state
  const autoStates = useMemo(
    () => PRIMARY_AUTONOMOUS_ACTIONS.map((a) => isActionEnabled(a.actionKey)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [settings.review_usage, settings.review_actions, settings.action_options],
  );
  const autoTri = computeTriState(autoStates);

  const handleToggleAutonomousParent = async () => {
    const allOn = autoStates.every(Boolean);
    if (allOn) {
      await applyPatch({ review_usage: true });
      return;
    }
    if (settings.review_usage) {
      await applyPatch({ review_usage: false });
    }
    for (const def of PRIMARY_AUTONOMOUS_ACTIONS) {
      if (!isActionEnabled(def.actionKey)) {
        await applyPatch({ toggle_review_action: [def.actionKey, true] });
      }
    }
  };

  const handleTogglePrimaryAutoAction = async (actionKey: string, currentEnabled: boolean) => {
    if (!currentEnabled && settings.review_usage) {
      // Explicitly keep all other primary actions requiring review before clearing review_usage
      // so enabling one child toggle never silently turns all 5 actions ON at once.
      for (const def of PRIMARY_AUTONOMOUS_ACTIONS) {
        if (def.actionKey !== actionKey) {
          await applyPatch({ toggle_review_action: [def.actionKey, false] });
        }
      }
      await applyPatch({ review_usage: false });
    }
    await applyPatch({ toggle_review_action: [actionKey, !currentEnabled] });
  };

  // Group 2: Vaults & Startup tri-state
  const vaultStartupStates = [
    settings.start_unlocked,
    settings.start_on_startup,
    settings.unlock_on_desktop_unlock,
    settings.resume_on_desktop_unlock,
  ];
  const vaultStartupTri = computeTriState(vaultStartupStates);

  const handleToggleVaultsStartupParent = async () => {
    const next = !vaultStartupStates.every(Boolean);
    await applyPatch({
      start_unlocked: next,
      start_on_startup: next,
      unlock_on_desktop_unlock: next,
      resume_on_desktop_unlock: next,
    });
  };

  // Group 3: Secret Requests & Popups tri-state
  const allowOwnerPrompts = settings.allow_owner_prompts ?? true;
  const autofillTotp = settings.autofill_totp ?? true;
  const popupStates = [settings.request_popups, allowOwnerPrompts, autofillTotp];
  const popupTri = computeTriState(popupStates);

  const handleTogglePopupsParent = async () => {
    const next = !popupStates.every(Boolean);
    await applyPatch({
      request_popups: next,
      allow_owner_prompts: next,
      autofill_totp: next,
    });
  };

  // Group 4: Optional Locking tri-state (both OFF by default!)
  const idleLockEnabled =
    settings.auto_lock_idle_minutes !== undefined && settings.auto_lock_idle_minutes !== null;
  const lockOnSleepEnabled = Boolean(settings.lock_on_sleep);
  const optionalLockStates = [idleLockEnabled, lockOnSleepEnabled];
  const optionalLockTri = computeTriState(optionalLockStates);

  const handleToggleOptionalLockParent = async () => {
    const next = !optionalLockStates.every(Boolean);
    await applyPatch({
      auto_lock_idle_minutes: next ? 15 : null,
      lock_on_sleep: next,
    });
  };

  // Group 5: Agent Pairing & Network tri-state
  const tier2Enabled = Boolean(settings.auto_approve_tier2);
  const remoteEnabled = Boolean(remoteReceiver?.enabled);
  const networkStates = remoteReceiver ? [remoteEnabled, tier2Enabled] : [tier2Enabled];
  const networkTri = computeTriState(networkStates);

  const handleToggleTier2 = async (next: boolean) => {
    setErrorMsg(null);
    try {
      if (onSetAutoApproveTier2) {
        await onSetAutoApproveTier2(next);
      } else {
        await onUpdateSettings({ auto_approve_tier2: next });
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleToggleNetworkParent = async () => {
    // Extra-caution Tier 2 auto-approval is strictly explicit opt-in via its child switch:
    // the group parent toggle may turn it OFF, but must never silently turn it ON.
    if (remoteReceiver && onUpdateRemoteReceiver) {
      const turnOffAll = remoteEnabled || tier2Enabled;
      if (turnOffAll) {
        if (tier2Enabled) {
          await handleToggleTier2(false);
        }
        if (remoteEnabled) {
          try {
            await onUpdateRemoteReceiver({
              enabled: false,
              owner_label: receiverOwnerLabel || remoteReceiver.owner_label,
              bind_addr: receiverBindAddr || remoteReceiver.bind_addr,
              advertise_host: receiverAdvertiseHost || remoteReceiver.advertise_host,
              allow_loopback: remoteReceiver.allow_loopback,
            });
          } catch (err) {
            setErrorMsg(err instanceof Error ? err.message : String(err));
          }
        }
        return;
      }
      try {
        await onUpdateRemoteReceiver({
          enabled: true,
          owner_label: receiverOwnerLabel || remoteReceiver.owner_label,
          bind_addr: receiverBindAddr || remoteReceiver.bind_addr,
          advertise_host: receiverAdvertiseHost || remoteReceiver.advertise_host,
          allow_loopback: remoteReceiver.allow_loopback,
        });
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
      }
      return;
    }

    if (tier2Enabled) {
      await handleToggleTier2(false);
    } else {
      // Expand the group so the user can review the Extra caution warning explicitly.
      setExpandedGroups((prev) => new Set<SettingsGroupId>(prev).add("network-pairing"));
    }
  };

  const handleResetDefaults = async () => {
    setErrorMsg(null);
    setStatusNotice(null);
    try {
      await onUpdateSettings({
        request_popups: true,
        allow_owner_prompts: true,
        autofill_totp: true,
        auto_lock_idle_minutes: null,
        lock_on_sleep: false,
        review_usage: false,
        start_unlocked: true,
        start_on_startup: false,
        resume_on_desktop_unlock: true,
        auto_approve_tier2: false,
      });
      setStatusNotice("Restored easy Keeper defaults.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const copySnippet = async (key: string, value: string) => {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      setCopiedKey(key);
      setTimeout(() => setCopiedKey((curr) => (curr === key ? null : curr)), 1600);
    }
  };

  const handleInstallIntegration = async (client: AgentClientSnippetDto) => {
    if (!onInstallClientIntegration) return;
    const clientId = client.id ?? client.key;
    setInstallingClientId(clientId);
    setErrorMsg(null);
    try {
      const result = await onInstallClientIntegration(clientId);
      setClientStatusById((prev) => ({
        ...prev,
        [clientId]: { ok: result.configured, message: result.message },
      }));
    } catch (err) {
      setClientStatusById((prev) => ({
        ...prev,
        [clientId]: {
          ok: false,
          message: err instanceof Error ? err.message : String(err),
        },
      }));
    } finally {
      setInstallingClientId(null);
    }
  };

  const handleSaveRemoteReceiver = async (enabledOverride?: boolean) => {
    if (!onUpdateRemoteReceiver) return;
    setReceiverBusy(true);
    setErrorMsg(null);
    setStatusNotice(null);
    try {
      await onUpdateRemoteReceiver({
        enabled: enabledOverride ?? Boolean(remoteReceiver?.enabled),
        owner_label: receiverOwnerLabel.trim(),
        bind_addr: receiverBindAddr.trim(),
        advertise_host: receiverAdvertiseHost.trim() || null,
        allow_loopback: remoteReceiver?.allow_loopback ?? false,
      });
      setStatusNotice("Remote prompt receiver settings saved.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setReceiverBusy(false);
    }
  };

  const handleCreatePairing = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onCreateRemotePairing || !newPairingLabel.trim()) return;
    setPairingBusy(true);
    setErrorMsg(null);
    setPairingCopied(false);
    try {
      const created = await onCreateRemotePairing(newPairingLabel.trim());
      setCreatedPairing(created);
      setNewPairingLabel("");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setPairingBusy(false);
    }
  };

  const handleCopyPairingUri = async () => {
    if (!createdPairing || !onCopyPairingUri) return;
    setErrorMsg(null);
    try {
      await onCopyPairingUri(createdPairing.pairing_uri);
      setPairingCopied(true);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  };

  const handleAddRemoteUserSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!onAddRemoteUser) return;
    setAddUserBusy(true);
    setErrorMsg(null);
    try {
      const input: AddPairedRemoteUserInput =
        addUserMode === "uri"
          ? {
              pairing_uri: addUserUri.trim(),
              set_default: addUserDefault,
            }
          : {
              alias: addUserAlias.trim(),
              display_name: addUserDisplayName.trim() || null,
              endpoint_url: addUserEndpoint.trim(),
              cert_sha256: addUserPin.trim(),
              token: addUserToken.trim(),
              set_default: addUserDefault,
            };
      await onAddRemoteUser(input);
      setAddUserUri("");
      setAddUserAlias("");
      setAddUserDisplayName("");
      setAddUserEndpoint("");
      setAddUserPin("");
      setAddUserToken("");
      setStatusNotice("Remote user paired.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setAddUserBusy(false);
    }
  };

  const handlePastePairingUriIntoAddUser = async () => {
    try {
      if (navigator.clipboard?.readText) {
        const text = (await navigator.clipboard.readText()).trim();
        if (text) setAddUserUri(text);
      }
    } catch {
      // Ignore clipboard permission denial
    }
  };

  const renderGroupHeader = (opts: {
    id: SettingsGroupId;
    icon: React.ReactNode;
    mutedIcon?: boolean;
    title: string;
    desc: string;
    tri: ReturnType<typeof computeTriState>;
    onParentToggle: () => void;
  }) => {
    const isExpanded = expandedGroups.has(opts.id);
    return (
      <div className="keeper-settings-group-header">
        <button
          type="button"
          className="keeper-group-expand-btn"
          aria-expanded={isExpanded}
          onClick={() => toggleGroup(opts.id)}
        >
          <span className={`keeper-group-icon-box${opts.mutedIcon ? " muted-tone" : ""}`}>
            {opts.icon}
          </span>
          <span className="keeper-group-text">
            <span className="keeper-group-title">{opts.title}</span>
            <span className="keeper-group-desc">{opts.desc}</span>
          </span>
        </button>

        <div className="keeper-group-controls">
          <span className={`keeper-state-count ${opts.tri.badgeClass}`} id={`state-count-${opts.id}`}>
            {opts.tri.label}
          </span>
          <button
            type="button"
            role="checkbox"
            aria-checked={opts.tri.aria}
            aria-describedby={`state-count-${opts.id}`}
            aria-label={`Toggle all options in ${opts.title} (${opts.tri.label})`}
            className="keeper-tri-switch"
            onClick={(e) => {
              e.stopPropagation();
              opts.onParentToggle();
            }}
          >
            <span className="keeper-switch-thumb">
              <span className="keeper-switch-dash" aria-hidden="true" />
            </span>
          </button>
          <button
            type="button"
            className="keeper-expand-chevron"
            aria-label={`${isExpanded ? "Collapse" : "Expand"} ${opts.title}`}
            onClick={() => toggleGroup(opts.id)}
          >
            <ChevronDownIcon size={14} />
          </button>
        </div>
      </div>
    );
  };

  return (
    <div className="keeper-settings-view" role="region" aria-label="Keeper Settings">
      <div className="keeper-settings-inner">
        <div className="keeper-settings-top">
          <div className="keeper-settings-top-left">
            <h2 className="keeper-settings-heading">Settings</h2>
            <p className="keeper-settings-lead">
              Choose what agents can do automatically and how Keeper keeps your vaults ready.
            </p>
          </div>
          <div className="keeper-settings-top-actions">
            <button type="button" className="keeper-btn keeper-btn-quiet keeper-btn-sm" onClick={onClose}>
              <ChevronLeftIcon size={14} />
              Back to Vault
            </button>
            <button
              type="button"
              className="keeper-btn keeper-btn-sm"
              onClick={() => void handleResetDefaults()}
            >
              Reset defaults
            </button>
          </div>
        </div>

        {errorMsg && (
          <div className="keeper-owner-error" role="alert">
            <ShieldAlertIcon size={14} />
            <span style={{ flex: 1 }}>{errorMsg}</span>
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet keeper-btn-sm"
              onClick={() => setErrorMsg(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {statusNotice && (
          <div className="keeper-calm-reassurance" role="status">
            <CheckIcon size={14} />
            <span style={{ flex: 1 }}>{statusNotice}</span>
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet keeper-btn-sm"
              onClick={() => setStatusNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}

        {/* GROUP 1: AUTONOMOUS MODE (Expanded by default) */}
        <section
          className={`keeper-settings-group${expandedGroups.has("autonomous-mode") ? " expanded" : ""}`}
        >
          {renderGroupHeader({
            id: "autonomous-mode",
            icon: <ShieldCheckIcon size={16} />,
            title: "Autonomous Mode",
            desc: "Let agents use approved credentials automatically without pop-ups.",
            tri: autoTri,
            onParentToggle: () => void handleToggleAutonomousParent(),
          })}

          {expandedGroups.has("autonomous-mode") && (
            <div className="keeper-settings-children">
              {PRIMARY_AUTONOMOUS_ACTIONS.map((item, idx) => {
                const enabled = autoStates[idx];
                return (
                  <div key={item.id} className="keeper-setting-child-row">
                    <div style={{ minWidth: 0 }}>
                      <div className="keeper-child-title">{item.title}</div>
                      <div className="keeper-child-desc">{item.desc}</div>
                    </div>
                    <button
                      type="button"
                      role="switch"
                      aria-checked={enabled}
                      aria-label={item.title}
                      className={`keeper-switch${enabled ? " checked" : ""}`}
                      onClick={() => void handleTogglePrimaryAutoAction(item.actionKey, enabled)}
                    >
                      <span className="keeper-switch-thumb" />
                    </button>
                  </div>
                );
              })}

              <div className="keeper-setting-child-block">
                <details className="keeper-tech-disclosure">
                  <summary>
                    <span>Advanced action &amp; token permissions</span>
                    <ChevronDownIcon size={13} />
                  </summary>
                  <div style={{ padding: "10px 13px", display: "flex", flexDirection: "column", gap: 10 }}>
                    <div className="keeper-switch-row">
                      <div>
                        <div className="keeper-child-title">Enable Auto Approve</div>
                        <div className="keeper-child-desc">
                          Master switch for automatic approval within approved token scopes.
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={!settings.review_usage}
                        aria-label="Enable Auto Approve"
                        className={`keeper-switch${!settings.review_usage ? " checked" : ""}`}
                        onClick={() => void applyPatch({ review_usage: !settings.review_usage })}
                      >
                        <span className="keeper-switch-thumb" />
                      </button>
                    </div>

                    {settings.action_options.map((opt) => (
                      <div
                        key={opt.key}
                        className={`keeper-switch-row${!opt.available ? " inactive" : ""}`}
                        style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div className="keeper-child-title">{opt.label}</div>
                          {opt.description && (
                            <div className="keeper-child-desc">{opt.description}</div>
                          )}
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={opt.enabled}
                          aria-label={opt.label}
                          className={`keeper-switch${opt.enabled ? " checked" : ""}`}
                          onClick={() =>
                            void applyPatch({ toggle_review_action: [opt.key, !opt.enabled] })
                          }
                        >
                          <span className="keeper-switch-thumb" />
                        </button>
                      </div>
                    ))}

                    {settings.guest_options.map((opt) => (
                      <div
                        key={opt.key}
                        className={`keeper-switch-row${!opt.available ? " inactive" : ""}`}
                        style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div className="keeper-child-title">{opt.label}</div>
                          {opt.description && (
                            <div className="keeper-child-desc">{opt.description}</div>
                          )}
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={opt.enabled}
                          aria-label={opt.label}
                          className={`keeper-switch${opt.enabled ? " checked" : ""}`}
                          onClick={() =>
                            void applyPatch({ toggle_guest_action: [opt.key, !opt.enabled] })
                          }
                        >
                          <span className="keeper-switch-thumb" />
                        </button>
                      </div>
                    ))}

                    {settings.scoped_options.map((opt) => (
                      <div
                        key={opt.key}
                        className={`keeper-switch-row${!opt.available ? " inactive" : ""}`}
                        style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}
                      >
                        <div style={{ minWidth: 0 }}>
                          <div className="keeper-child-title">{opt.label}</div>
                          {opt.description && (
                            <div className="keeper-child-desc">{opt.description}</div>
                          )}
                        </div>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={opt.enabled}
                          aria-label={opt.label}
                          className={`keeper-switch${opt.enabled ? " checked" : ""}`}
                          onClick={() =>
                            void applyPatch({ toggle_scoped_action: [opt.key, !opt.enabled] })
                          }
                        >
                          <span className="keeper-switch-thumb" />
                        </button>
                      </div>
                    ))}

                    <div
                      style={{
                        borderTop: "1px solid var(--line)",
                        paddingTop: 8,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 12,
                      }}
                    >
                      <span className="keeper-child-title">Default Token Life Span (Days)</span>
                      <input
                        type="number"
                        min={1}
                        max={365}
                        className="keeper-input"
                        style={{ width: 88, minHeight: 30 }}
                        value={settings.token_lifespan_days}
                        onChange={(e) => {
                          const val = Number(e.target.value);
                          if (Number.isInteger(val) && val >= 1 && val <= 365) {
                            void applyPatch({ token_lifespan_days: val });
                          }
                        }}
                      />
                    </div>

                    <div
                      className="keeper-switch-row"
                      style={{ borderTop: "1px solid var(--line)", paddingTop: 8 }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div className="keeper-child-title" style={{ color: "var(--danger-ink)" }}>
                          Token Auto-Approval (I Understand)
                        </div>
                        <div className="keeper-child-desc">
                          Can automatically grant broader token access or edits without individual review.
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={settings.token_auto_approval_acknowledged}
                        aria-label="I Understand"
                        className={`keeper-switch danger${settings.token_auto_approval_acknowledged ? " checked" : ""}`}
                        onClick={() =>
                          void applyPatch({
                            token_auto_approval_acknowledged:
                              !settings.token_auto_approval_acknowledged,
                          })
                        }
                      >
                        <span className="keeper-switch-thumb" />
                      </button>
                    </div>

                    {settings.token_auto_approval_acknowledged &&
                      settings.token_danger_options.map((opt) => (
                        <div
                          key={opt.key}
                          className={`keeper-switch-row${!opt.available ? " inactive" : ""}`}
                          style={{ borderTop: "1px solid var(--line)", paddingTop: 6 }}
                        >
                          <div className="keeper-child-title" style={{ color: "var(--danger-ink)" }}>
                            {opt.label}
                          </div>
                          <button
                            type="button"
                            role="switch"
                            aria-checked={opt.enabled}
                            aria-label={opt.label}
                            className={`keeper-switch danger${opt.enabled ? " checked" : ""}`}
                            onClick={() =>
                              void applyPatch({ toggle_token_danger: [opt.key, !opt.enabled] })
                            }
                          >
                            <span className="keeper-switch-thumb" />
                          </button>
                        </div>
                      ))}
                  </div>
                </details>
              </div>
            </div>
          )}
        </section>

        {/* GROUP 2: VAULTS & STARTUP (Collapsed by default) */}
        <section
          className={`keeper-settings-group${expandedGroups.has("vaults-startup") ? " expanded" : ""}`}
        >
          {renderGroupHeader({
            id: "vaults-startup",
            icon: <VaultUnlockedIcon size={16} />,
            title: "Vaults & Startup",
            desc: "Keep your vaults open and ready automatically when Keeper launches.",
            tri: vaultStartupTri,
            onParentToggle: () => void handleToggleVaultsStartupParent(),
          })}

          {expandedGroups.has("vaults-startup") && (
            <div className="keeper-settings-children">
              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Open &amp; auto-unlock all vaults on launch</div>
                  <div className="keeper-child-desc">
                    Unlocks saved vaults automatically at startup using your OS keyring.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.start_unlocked}
                  aria-label="Start Unlocked"
                  className={`keeper-switch${settings.start_unlocked ? " checked" : ""}`}
                  onClick={() => void applyPatch({ start_unlocked: !settings.start_unlocked })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Open on Startup</div>
                  <div className="keeper-child-desc">
                    Launches Keeper quietly in the system tray when you sign in, restoring your
                    previous Agent Access and Auto Approve settings.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.start_on_startup}
                  aria-label="Open on Startup"
                  className={`keeper-switch${settings.start_on_startup ? " checked" : ""}`}
                  onClick={() => void applyPatch({ start_on_startup: !settings.start_on_startup })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Unlock vaults on desktop unlock</div>
                  <div className="keeper-child-desc">
                    Uses saved keyring passwords to reopen vaults after your screen unlocks.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.unlock_on_desktop_unlock}
                  aria-label="Unlock Vaults on Desktop Unlock"
                  className={`keeper-switch${settings.unlock_on_desktop_unlock ? " checked" : ""}`}
                  onClick={() =>
                    void applyPatch({
                      unlock_on_desktop_unlock: !settings.unlock_on_desktop_unlock,
                    })
                  }
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Resume agent access when unlocked</div>
                  <div className="keeper-child-desc">
                    Restores active agent permissions automatically once your vaults are open.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.resume_on_desktop_unlock}
                  aria-label="Resume Agent Access on Unlock"
                  className={`keeper-switch${settings.resume_on_desktop_unlock ? " checked" : ""}`}
                  onClick={() =>
                    void applyPatch({
                      resume_on_desktop_unlock: !settings.resume_on_desktop_unlock,
                    })
                  }
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-block">
                {sessionLockUnavailable && (
                  <div className="keeper-notice" role="status">
                    <span>
                      <strong>Session lock monitor unavailable:</strong> No desktop ScreenSaver /
                      logind lock service detected. Keeper applies a {idleAutoLockMinutes ?? 15}-minute
                      idle auto-lock timeout when enabled.
                    </span>
                  </div>
                )}

                <div className="keeper-settings-subcard">
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <strong style={{ fontSize: 13 }}>Registered KeePass Vaults</strong>
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-primary keeper-btn-sm"
                      onClick={onAddVault}
                    >
                      <PlusIcon size={13} />
                      Add KeePass Vault
                    </button>
                  </div>

                  {vaults.length === 0 ? (
                    <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                      No KeePass databases registered yet.
                    </div>
                  ) : (
                    vaults.map((v) => (
                      <div
                        key={v.id}
                        style={{
                          paddingTop: 10,
                          borderTop: "1px solid var(--line)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 8,
                        }}
                      >
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 10,
                            flexWrap: "wrap",
                          }}
                        >
                          <div style={{ minWidth: 0 }}>
                            <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                              <strong style={{ fontSize: 13 }}>{v.name}</strong>
                              {v.autonomous_sandbox && (
                                <span className="keeper-badge autonomous">Autonomous</span>
                              )}
                              {v.startup_unlock_status === "retrying" && (
                                <span className="keeper-badge warning" role="status">
                                  Waiting for vault file (SMB retry active)...
                                </span>
                              )}
                              {v.startup_unlock_status === "failed" && (
                                <span className="keeper-badge failure" role="status">
                                  Startup auto-unlock failed
                                </span>
                              )}
                            </div>
                            <div className="keeper-muted" style={{ fontSize: 11.5 }}>
                              {v.database_path} ·{" "}
                              {v.has_saved_password ? "OS keyring saved password" : "Manual unlock"}
                            </div>
                          </div>

                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-sm"
                              onClick={() => {
                                setErrorMsg(null);
                                void (v.locked ? onUnlockVault(v.id) : onLockVault(v.id)).catch(
                                  (err) => {
                                    setErrorMsg(err instanceof Error ? err.message : String(err));
                                  },
                                );
                              }}
                            >
                              {v.locked ? "Unlock" : "Lock"}
                            </button>
                            {v.has_saved_password && onForgetSavedPassword && (
                              <button
                                type="button"
                                className="keeper-btn keeper-btn-sm"
                                onClick={() => {
                                  setErrorMsg(null);
                                  void onForgetSavedPassword(v.id).catch((err) => {
                                    setErrorMsg(err instanceof Error ? err.message : String(err));
                                  });
                                }}
                              >
                                Forget Saved Password
                              </button>
                            )}
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-danger keeper-btn-sm"
                              onClick={() => setConfirmRemoveVault(v)}
                            >
                              <TrashIcon size={13} />
                              Remove
                            </button>
                          </div>
                        </div>

                        {(onSetVaultAutoUnlock || onSetVaultAutonomousMode) && (
                          <div
                            style={{
                              padding: "8px 10px",
                              borderRadius: 8,
                              background: "var(--surface-subtle)",
                              border: "1px solid var(--line)",
                              display: "flex",
                              flexDirection: "column",
                              gap: 8,
                            }}
                          >
                            {onSetVaultAutoUnlock && (
                              <div className="keeper-switch-row">
                                <div style={{ minWidth: 0 }}>
                                  <div className="keeper-child-title">Auto-unlock on startup</div>
                                  <div className="keeper-child-desc">
                                    {v.has_saved_password
                                      ? "Opens automatically at startup using saved OS keyring password."
                                      : "No saved keyring password yet — unlock with Remember enabled."}
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  role="switch"
                                  aria-checked={Boolean(v.auto_unlock_on_startup)}
                                  aria-label={`Auto-unlock on startup (${v.name})`}
                                  className={`keeper-switch${v.auto_unlock_on_startup ? " checked" : ""}`}
                                  onClick={() => {
                                    setErrorMsg(null);
                                    void onSetVaultAutoUnlock(
                                      v.id,
                                      !v.auto_unlock_on_startup,
                                    ).catch((err) => {
                                      setErrorMsg(err instanceof Error ? err.message : String(err));
                                    });
                                  }}
                                >
                                  <span className="keeper-switch-thumb" />
                                </button>
                              </div>
                            )}

                            {onSetVaultAutonomousMode && (
                              <div
                                className="keeper-switch-row"
                                style={
                                  onSetVaultAutoUnlock
                                    ? { borderTop: "1px solid var(--line)", paddingTop: 8 }
                                    : undefined
                                }
                              >
                                <div style={{ minWidth: 0 }}>
                                  <div className="keeper-child-title">Autonomous Sandbox Mode</div>
                                  <div className="keeper-child-desc">
                                    Zero-popup access for this isolated sandbox vault only while
                                    personal vaults stay human-gated.
                                  </div>
                                </div>
                                <button
                                  type="button"
                                  role="switch"
                                  aria-checked={Boolean(v.autonomous_sandbox)}
                                  aria-label={`Autonomous Sandbox Mode (${v.name})`}
                                  className={`keeper-switch amber${v.autonomous_sandbox ? " checked" : ""}`}
                                  onClick={() => {
                                    setErrorMsg(null);
                                    if (v.autonomous_sandbox) {
                                      void onSetVaultAutonomousMode(v.id, false, null).catch(
                                        (err) => {
                                          setErrorMsg(
                                            err instanceof Error ? err.message : String(err),
                                          );
                                        },
                                      );
                                    } else {
                                      setConfirmAutonomousVault(v);
                                    }
                                  }}
                                >
                                  <span className="keeper-switch-thumb" />
                                </button>
                              </div>
                            )}
                          </div>
                        )}
                      </div>
                    ))
                  )}
                </div>

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 12,
                  }}
                >
                  <span className="keeper-child-title">Activity Retention (Days)</span>
                  <input
                    type="number"
                    min={1}
                    max={365}
                    className="keeper-input"
                    style={{ width: 88, minHeight: 30 }}
                    value={settings.retention_days}
                    onChange={(e) => {
                      const val = Number(e.target.value);
                      if (Number.isInteger(val) && val >= 1 && val <= 365) {
                        void applyPatch({ retention_days: val });
                      }
                    }}
                  />
                </div>
              </div>
            </div>
          )}
        </section>

        {/* GROUP 3: SECRET REQUESTS & POPUPS (Collapsed by default) */}
        <section
          className={`keeper-settings-group${expandedGroups.has("popups") ? " expanded" : ""}`}
        >
          {renderGroupHeader({
            id: "popups",
            icon: <BellIcon size={16} />,
            title: "Secret Requests & Popups",
            desc: "Control how Keeper asks you to save new logins or enter one-time secrets.",
            tri: popupTri,
            onParentToggle: () => void handleTogglePopupsParent(),
          })}

          {expandedGroups.has("popups") && (
            <div className="keeper-settings-children">
              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Show separate pop-up windows for requests</div>
                  <div className="keeper-child-desc">
                    Pops up a focused window whenever an agent needs a decision or one-time secret.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={settings.request_popups}
                  aria-label="Show separate pop-up windows for requests"
                  className={`keeper-switch${settings.request_popups ? " checked" : ""}`}
                  onClick={() => void applyPatch({ request_popups: !settings.request_popups })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">
                    Allow missing login &amp; one-time secret requests
                  </div>
                  <div className="keeper-child-desc">
                    Lets agents ask you to save a login or enter a single-use code, PIN, or password.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={allowOwnerPrompts}
                  aria-label="Allow missing login & one-time secret requests"
                  className={`keeper-switch${allowOwnerPrompts ? " checked" : ""}`}
                  onClick={() => void applyPatch({ allow_owner_prompts: !allowOwnerPrompts })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Auto-fill saved 2FA codes (TOTP)</div>
                  <div className="keeper-child-desc">
                    Supplies rotating authenticator codes automatically on approved websites.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={autofillTotp}
                  aria-label="Auto-fill saved 2FA codes (TOTP)"
                  className={`keeper-switch${autofillTotp ? " checked" : ""}`}
                  onClick={() => void applyPatch({ autofill_totp: !autofillTotp })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>
            </div>
          )}
        </section>

        {/* GROUP 4: OPTIONAL LOCKING (Expanded by default; both OFF by default) */}
        <section
          className={`keeper-settings-group${expandedGroups.has("optional-locking") ? " expanded" : ""}`}
        >
          {renderGroupHeader({
            id: "optional-locking",
            icon: <LockIcon size={16} />,
            mutedIcon: true,
            title: "Optional Locking",
            desc: "Optional power-user lock timers — vaults stay unlocked until you manually click Lock.",
            tri: optionalLockTri,
            onParentToggle: () => void handleToggleOptionalLockParent(),
          })}

          {expandedGroups.has("optional-locking") && (
            <div className="keeper-settings-children">
              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">
                    <span>Auto-lock after inactivity</span>
                    <span className={`keeper-value-pill${idleLockEnabled ? " active" : ""}`}>
                      {idleLockEnabled ? `${settings.auto_lock_idle_minutes} min` : "Never"}
                    </span>
                  </div>
                  <div className="keeper-child-desc">
                    Vaults stay unlocked indefinitely unless you turn on an inactivity timer.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={idleLockEnabled}
                  aria-label="Auto-lock after inactivity"
                  className={`keeper-switch${idleLockEnabled ? " checked" : ""}`}
                  onClick={() =>
                    void applyPatch({
                      auto_lock_idle_minutes: idleLockEnabled ? null : 15,
                    })
                  }
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">Lock vaults when computer sleeps</div>
                  <div className="keeper-child-desc">
                    Keep vaults open across sleep, screen lock, or remote disconnect when turned off.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={lockOnSleepEnabled}
                  aria-label="Lock vaults when computer sleeps"
                  className={`keeper-switch${lockOnSleepEnabled ? " checked" : ""}`}
                  onClick={() => void applyPatch({ lock_on_sleep: !lockOnSleepEnabled })}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>
            </div>
          )}
        </section>

        {/* GROUP 5: AGENT PAIRING & NETWORK (Collapsed by default) */}
        <section
          className={`keeper-settings-group${expandedGroups.has("network-pairing") ? " expanded" : ""}`}
        >
          {renderGroupHeader({
            id: "network-pairing",
            icon: <GlobeRemoteIcon size={16} />,
            title: "Agent Pairing & Network",
            desc: "Connect local assistants via MCP, pair trusted apps, and receive LAN / Tailscale remote prompts.",
            tri: networkTri,
            onParentToggle: () => void handleToggleNetworkParent(),
          })}

          {expandedGroups.has("network-pairing") && (
            <div className="keeper-settings-children">
              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">
                    <span>Local command runner (redacted output)</span>
                    <span className="keeper-caution-badge">
                      <ShieldAlertIcon size={10} />
                      Extra caution
                    </span>
                  </div>
                  <div className="keeper-child-desc">
                    Caution: passes secrets to approved non-shell local CLIs with streaming output
                    redaction.
                  </div>
                </div>
                <button
                  type="button"
                  role="switch"
                  aria-checked={tier2Enabled}
                  aria-label="Auto-approve Tier 2 (Local command runner)"
                  className={`keeper-switch${tier2Enabled ? " checked" : ""}`}
                  onClick={() => void handleToggleTier2(!tier2Enabled)}
                >
                  <span className="keeper-switch-thumb" />
                </button>
              </div>

              <div className="keeper-setting-child-row">
                <div style={{ minWidth: 0 }}>
                  <div className="keeper-child-title">
                    Strict origin locking &amp; 30-day activity history
                  </div>
                  <div className="keeper-child-desc">
                    Blocks mismatched websites and keeps a local 30-day activity log.
                  </div>
                </div>
                <span className="keeper-locked-on-pill">
                  <LockIcon size={10} />
                  Always on
                </span>
              </div>

              <div className="keeper-setting-child-block">
                {/* RECEIVE REMOTE PROMPTS (LAN / TAILSCALE) */}
                {remoteReceiver && (
                  <div className="keeper-settings-subcard" aria-label="Receive Remote Prompts">
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 12,
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 7, flexWrap: "wrap" }}>
                          <strong style={{ fontSize: 13 }}>
                            Receive Remote Prompts (LAN / Tailscale)
                          </strong>
                          <span
                            className={`keeper-badge ${
                              remoteReceiver.running && !remoteReceiver.paused
                                ? "success"
                                : remoteReceiver.paused
                                  ? "warning"
                                  : "muted"
                            }`}
                          >
                            {remoteReceiver.running && !remoteReceiver.paused
                              ? "Listening"
                              : remoteReceiver.paused
                                ? "Paused"
                                : "Off"}
                          </span>
                        </div>
                        <div className="keeper-child-desc">
                          Accept TLS 1.3 pinned prompt pop-ups from paired Agent VMs over Tailscale
                          or private LAN.
                        </div>
                      </div>
                      <button
                        type="button"
                        role="switch"
                        aria-checked={remoteReceiver.enabled}
                        aria-label="Enable Receive Remote Prompts"
                        className={`keeper-switch${remoteReceiver.enabled ? " checked" : ""}`}
                        disabled={receiverBusy}
                        onClick={() => void handleSaveRemoteReceiver(!remoteReceiver.enabled)}
                      >
                        <span className="keeper-switch-thumb" />
                      </button>
                    </div>

                    <div className="keeper-form-grid-3">
                      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <span className="keeper-field-label" style={{ marginBottom: 0 }}>
                          Owner label
                        </span>
                        <input
                          type="text"
                          className="keeper-input"
                          style={{ minHeight: 32 }}
                          value={receiverOwnerLabel}
                          onChange={(e) => setReceiverOwnerLabel(e.target.value)}
                          placeholder="alice"
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <span className="keeper-field-label" style={{ marginBottom: 0 }}>
                          Bind address
                        </span>
                        <input
                          type="text"
                          className="keeper-input"
                          style={{ minHeight: 32 }}
                          value={receiverBindAddr}
                          onChange={(e) => setReceiverBindAddr(e.target.value)}
                          placeholder="192.168.50.10:49321"
                        />
                      </label>
                      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <span className="keeper-field-label" style={{ marginBottom: 0 }}>
                          Advertise host
                        </span>
                        <input
                          type="text"
                          className="keeper-input"
                          style={{ minHeight: 32 }}
                          value={receiverAdvertiseHost}
                          onChange={(e) => setReceiverAdvertiseHost(e.target.value)}
                          placeholder="192.168.50.10"
                        />
                      </label>
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-sm"
                        style={{ height: 32 }}
                        disabled={receiverBusy}
                        onClick={() => void handleSaveRemoteReceiver()}
                      >
                        {receiverBusy ? "Saving…" : "Save"}
                      </button>
                    </div>

                    {isWildcardBind(receiverBindAddr) && (
                      <div className="keeper-notice" role="alert">
                        <span>
                          <strong>Shared-interface warning:</strong> Binding to{" "}
                          <code>{receiverBindAddr}</code> listens on all local interfaces. Your
                          per-VM Bearer token (not IP filtering) is the primary security boundary on
                          shared LANs.
                        </span>
                      </div>
                    )}

                    {remoteReceiver.cert_sha256 && (
                      <div className="keeper-muted" style={{ fontSize: 11.5 }}>
                        TLS cert pin:{" "}
                        <code title={remoteReceiver.cert_sha256}>
                          {shortFingerprint(remoteReceiver.cert_sha256)}
                        </code>
                      </div>
                    )}

                    {remoteReceiver.last_error && (
                      <div className="keeper-owner-error" role="alert">
                        {remoteReceiver.last_error}
                      </div>
                    )}

                    {/* + Pair New Agent VM */}
                    {onCreateRemotePairing && (
                      <form
                        onSubmit={(e) => void handleCreatePairing(e)}
                        style={{
                          display: "flex",
                          gap: 8,
                          paddingTop: 6,
                          borderTop: "1px solid var(--line)",
                          alignItems: "center",
                        }}
                      >
                        <input
                          type="text"
                          className="keeper-input"
                          style={{ flex: 1, minHeight: 32 }}
                          aria-label="New Agent VM label"
                          placeholder="Agent VM label (e.g. dev-vm-01)"
                          value={newPairingLabel}
                          onChange={(e) => setNewPairingLabel(e.target.value)}
                        />
                        <button
                          type="submit"
                          className="keeper-btn keeper-btn-primary keeper-btn-sm"
                          disabled={pairingBusy || !newPairingLabel.trim()}
                        >
                          <PlusIcon size={13} />
                          {pairingBusy ? "Pairing…" : "Pair New Agent VM"}
                        </button>
                      </form>
                    )}

                    {createdPairing && (
                      <div className="keeper-autonomous-banner" role="status">
                        <div style={{ flex: 1, minWidth: 0, display: "flex", flexDirection: "column", gap: 6 }}>
                          <div className="keeper-autonomous-banner-title">
                            One-time pairing URI for {createdPairing.pairing.label}
                          </div>
                          <div style={{ fontSize: 12 }}>
                            Shown once — paste on your Agent VM now. Keeper stores only the SHA-256
                            token hash.
                          </div>
                          <div className="keeper-secret-box" data-testid="created-pairing-uri">
                            {createdPairing.pairing_uri}
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-primary keeper-btn-sm"
                              onClick={() => void handleCopyPairingUri()}
                            >
                              <CopyIcon size={13} />
                              {pairingCopied ? "Copied — clears in 60s" : "Copy Pairing URI"}
                            </button>
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                              onClick={() => {
                                setCreatedPairing(null);
                                setPairingCopied(false);
                              }}
                            >
                              Dismiss
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* Active VM Pairings List */}
                    {remoteReceiver.pairings.length > 0 && (
                      <div
                        style={{
                          display: "flex",
                          flexDirection: "column",
                          gap: 6,
                          paddingTop: 6,
                          borderTop: "1px solid var(--line)",
                        }}
                      >
                        <div className="keeper-field-k">Active Agent VM Pairings</div>
                        {remoteReceiver.pairings.map((p) => (
                          <div
                            key={p.id}
                            style={{
                              display: "flex",
                              alignItems: "center",
                              justifyContent: "space-between",
                              gap: 8,
                              padding: "6px 9px",
                              borderRadius: 8,
                              background: "var(--surface-subtle)",
                              border: "1px solid var(--line)",
                            }}
                          >
                            <div style={{ minWidth: 0 }}>
                              <strong style={{ fontSize: 12.5 }}>{p.label}</strong>
                              <span className="keeper-muted" style={{ fontSize: 11, marginLeft: 8 }}>
                                {p.created_at.slice(0, 10)}
                              </span>
                            </div>
                            {onRevokeRemotePairing && (
                              <button
                                type="button"
                                className="keeper-btn keeper-btn-danger keeper-btn-sm"
                                aria-label={`Revoke pairing ${p.label}`}
                                onClick={() => void onRevokeRemotePairing(p.id)}
                              >
                                Revoke
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )}

                {/* PAIRED REMOTE USERS (Agent VM Sender Side) */}
                {(onAddRemoteUser || remoteUsers.length > 0) && (
                  <div className="keeper-settings-subcard" aria-label="Paired Remote Users">
                    <div
                      style={{
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 8,
                      }}
                    >
                      <div>
                        <strong style={{ fontSize: 13 }}>Paired Remote Users</strong>
                        <div className="keeper-child-desc">
                          Route agent credential &amp; approval prompts from this VM to a user&apos;s
                          desktop Keeper over TLS 1.3.
                        </div>
                      </div>
                    </div>

                    {remoteUsers.length === 0 ? (
                      <div className="keeper-muted" style={{ fontSize: 12 }}>
                        No remote users paired on this device yet.
                      </div>
                    ) : (
                      <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                        {remoteUsers.map((u) => {
                          const testRes = testResultsByAlias[u.alias];
                          return (
                            <div
                              key={u.alias}
                              style={{
                                padding: "6px 10px",
                                borderRadius: 8,
                                background: "var(--surface-subtle)",
                                border: "1px solid var(--line)",
                                display: "flex",
                                flexDirection: "column",
                                gap: 5,
                              }}
                            >
                              <div
                                style={{
                                  display: "flex",
                                  alignItems: "center",
                                  justifyContent: "space-between",
                                  gap: 8,
                                  flexWrap: "wrap",
                                }}
                              >
                                <div style={{ minWidth: 0 }}>
                                  <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                                    <strong style={{ fontSize: 12.5 }}>{u.display_name}</strong>
                                    <span className="keeper-quiet-tag">{u.alias}</span>
                                    {u.is_default && (
                                      <span className="keeper-badge success">Default</span>
                                    )}
                                  </div>
                                  <div className="keeper-muted" style={{ fontSize: 11.5 }}>
                                    <code>{u.endpoint_url}</code> · pin{" "}
                                    <code>{shortFingerprint(u.cert_sha256)}</code>
                                  </div>
                                </div>
                                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                                  {onTestRemoteUser && (
                                    <button
                                      type="button"
                                      className="keeper-btn keeper-btn-sm"
                                      disabled={testingAlias === u.alias}
                                      onClick={async () => {
                                        setTestingAlias(u.alias);
                                        try {
                                          const res = await onTestRemoteUser(u.alias);
                                          setTestResultsByAlias((prev) => ({
                                            ...prev,
                                            [u.alias]: res,
                                          }));
                                        } finally {
                                          setTestingAlias(null);
                                        }
                                      }}
                                    >
                                      {testingAlias === u.alias ? "Testing…" : "Test"}
                                    </button>
                                  )}
                                  {onSetDefaultRemoteUser && !u.is_default && (
                                    <button
                                      type="button"
                                      className="keeper-btn keeper-btn-sm"
                                      onClick={() => void onSetDefaultRemoteUser(u.alias)}
                                    >
                                      Set Default
                                    </button>
                                  )}
                                  {onRemoveRemoteUser && (
                                    <button
                                      type="button"
                                      className="keeper-btn keeper-btn-danger keeper-btn-sm"
                                      aria-label={`Remove remote user ${u.alias}`}
                                      onClick={() => void onRemoveRemoteUser(u.alias)}
                                    >
                                      Remove
                                    </button>
                                  )}
                                </div>
                              </div>

                              {testRes && (
                                <div
                                  className="keeper-muted"
                                  style={{
                                    fontSize: 11.5,
                                    color: testRes.reachable
                                      ? "var(--success-ink)"
                                      : "var(--danger-ink)",
                                  }}
                                >
                                  {testRes.reachable
                                    ? `Connected (${testRes.latency_ms ?? 0}ms · ${testRes.transport ?? "lan"} · ${testRes.owner_label ?? u.alias})`
                                    : testRes.error ?? "Unable to reach remote user"}
                                </div>
                              )}
                            </div>
                          );
                        })}
                      </div>
                    )}

                    {onAddRemoteUser && (
                      <form
                        onSubmit={(e) => void handleAddRemoteUserSubmit(e)}
                        style={{
                          paddingTop: 6,
                          borderTop: "1px solid var(--line)",
                          display: "flex",
                          flexDirection: "column",
                          gap: 6,
                        }}
                      >
                        <div
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 8,
                            flexWrap: "wrap",
                          }}
                        >
                          <div style={{ display: "flex", alignItems: "center", gap: 12, flexWrap: "wrap" }}>
                            <strong style={{ fontSize: 12.5 }}>Add Remote User</strong>
                            <label className="keeper-checkbox-row" style={{ fontSize: 11.5 }}>
                              <input
                                type="checkbox"
                                checked={addUserDefault}
                                onChange={(e) => setAddUserDefault(e.target.checked)}
                              />
                              <span>Set as default remote user</span>
                            </label>
                          </div>
                          <div style={{ display: "flex", gap: 4 }}>
                            <button
                              type="button"
                              className={`keeper-btn keeper-btn-sm${addUserMode === "uri" ? " keeper-btn-accent" : " keeper-btn-quiet"}`}
                              onClick={() => setAddUserMode("uri")}
                            >
                              Pairing URI
                            </button>
                            <button
                              type="button"
                              className={`keeper-btn keeper-btn-sm${addUserMode === "manual" ? " keeper-btn-accent" : " keeper-btn-quiet"}`}
                              onClick={() => setAddUserMode("manual")}
                            >
                              Manual
                            </button>
                          </div>
                        </div>

                        {addUserMode === "uri" ? (
                          <div style={{ display: "flex", gap: 6, alignItems: "center" }}>
                            <input
                              type="text"
                              className="keeper-input"
                              style={{ flex: 1, minHeight: 32 }}
                              aria-label="Pairing URI"
                              placeholder="Paste keeper-pair://v1?... URI"
                              value={addUserUri}
                              onChange={(e) => setAddUserUri(e.target.value)}
                            />
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-sm"
                              style={{ height: 32 }}
                              onClick={() => void handlePastePairingUriIntoAddUser()}
                            >
                              <ClipboardIcon size={13} />
                              Paste
                            </button>
                            <button
                              type="submit"
                              className="keeper-btn keeper-btn-primary keeper-btn-sm"
                              style={{ height: 32 }}
                              disabled={addUserBusy || !addUserUri.trim()}
                            >
                              {addUserBusy ? "Adding…" : "Add Remote User"}
                            </button>
                          </div>
                        ) : (
                          <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                            <div className="keeper-form-grid-2">
                              <input
                                type="text"
                                className="keeper-input"
                                aria-label="Remote user alias"
                                placeholder="Alias (e.g. alice)"
                                value={addUserAlias}
                                onChange={(e) => setAddUserAlias(e.target.value)}
                              />
                              <input
                                type="text"
                                className="keeper-input"
                                aria-label="Remote user URL"
                                placeholder="https://192.168.50.10:49321"
                                value={addUserEndpoint}
                                onChange={(e) => setAddUserEndpoint(e.target.value)}
                              />
                            </div>
                            <div className="keeper-form-grid-2">
                              <input
                                type="text"
                                className="keeper-input"
                                aria-label="TLS certificate SHA-256 pin"
                                placeholder="64-hex SHA-256 cert pin"
                                value={addUserPin}
                                onChange={(e) => setAddUserPin(e.target.value)}
                              />
                              <input
                                type="password"
                                className="keeper-input"
                                aria-label="Pairing token"
                                placeholder="kp_rt_..."
                                value={addUserToken}
                                onChange={(e) => setAddUserToken(e.target.value)}
                              />
                            </div>
                            <div style={{ display: "flex", justifyContent: "flex-end" }}>
                              <button
                                type="submit"
                                className="keeper-btn keeper-btn-primary keeper-btn-sm"
                                disabled={
                                  addUserBusy || !addUserAlias.trim() || !addUserEndpoint.trim()
                                }
                              >
                                {addUserBusy ? "Adding…" : "Add Remote User"}
                              </button>
                            </div>
                          </div>
                        )}
                      </form>
                    )}
                  </div>
                )}

                {/* LOCAL MCP AGENT CLIENTS */}
                {settings.agent_clients.length > 0 && (
                  <div className="keeper-settings-subcard">
                    <strong style={{ fontSize: 13 }}>Local MCP Agent Connections</strong>
                    {settings.agent_clients.map((client) => {
                      const clientId = client.id ?? client.key;
                      const badge = resolveClientBadge(client);
                      const installStatus = clientStatusById[clientId];
                      const isInstalling = installingClientId === clientId;
                      return (
                        <div
                          key={clientId}
                          style={{
                            paddingTop: 8,
                            borderTop: "1px solid var(--line)",
                            display: "flex",
                            flexDirection: "column",
                            gap: 6,
                          }}
                        >
                          <div
                            style={{
                              display: "flex",
                              justifyContent: "space-between",
                              alignItems: "center",
                              gap: 8,
                              flexWrap: "wrap",
                            }}
                          >
                            <strong style={{ fontSize: 12.5 }}>{client.label}</strong>
                            <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                              <span className={`keeper-badge ${badge.tone}`}>{badge.label}</span>
                              {onInstallClientIntegration && (
                                <button
                                  type="button"
                                  className="keeper-btn keeper-btn-primary keeper-btn-sm"
                                  disabled={isInstalling}
                                  onClick={() => void handleInstallIntegration(client)}
                                >
                                  {isInstalling ? "Installing…" : "Install Integration"}
                                </button>
                              )}
                            </div>
                          </div>
                          <div style={{ display: "flex", gap: 6 }}>
                            <input
                              type="text"
                              readOnly
                              className="keeper-input"
                              style={{ flex: 1, minHeight: 30, fontSize: 12 }}
                              aria-label={`${client.label} skill path`}
                              value={client.skill_path}
                            />
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-sm"
                              onClick={() => void copySnippet(clientId, client.skill_path)}
                            >
                              <CopyIcon size={13} />
                              {copiedKey === clientId ? "Copied" : "Copy"}
                            </button>
                          </div>
                          {installStatus && (
                            <div
                              className="keeper-muted"
                              style={{
                                fontSize: 11.5,
                                color: installStatus.ok ? "var(--success-ink)" : "var(--danger-ink)",
                              }}
                            >
                              {installStatus.message}
                            </div>
                          )}
                        </div>
                      );
                    })}

                    <details className="keeper-tech-disclosure">
                      <summary>
                        <span>Manual MCP configuration snippets</span>
                        <ChevronDownIcon size={13} />
                      </summary>
                      <div style={{ padding: "10px 12px", display: "flex", flexDirection: "column", gap: 10 }}>
                        <div>
                          <div className="keeper-field-k">MCP Command</div>
                          <div style={{ display: "flex", gap: 6, marginTop: 4 }}>
                            <input
                              type="text"
                              readOnly
                              className="keeper-input"
                              style={{ flex: 1, minHeight: 30 }}
                              value={settings.mcp_command}
                            />
                            <button
                              type="button"
                              className="keeper-btn keeper-btn-sm"
                              onClick={() => void copySnippet("cmd", settings.mcp_command)}
                            >
                              {copiedKey === "cmd" ? "Copied" : "Copy"}
                            </button>
                          </div>
                        </div>

                        <div>
                          <div className="keeper-field-k">MCP Config JSON</div>
                          <pre className="keeper-code-block" style={{ marginTop: 4 }}>
                            {settings.mcp_json_snippet}
                          </pre>
                        </div>

                        {settings.vscode_mcp_json_snippet && (
                          <div>
                            <div className="keeper-field-k">VS Code MCP Config (mcp.json)</div>
                            <pre className="keeper-code-block" style={{ marginTop: 4 }}>
                              {settings.vscode_mcp_json_snippet}
                            </pre>
                          </div>
                        )}

                        <div>
                          <div className="keeper-field-k">Codex MCP Config (TOML)</div>
                          <pre className="keeper-code-block" style={{ marginTop: 4 }}>
                            {settings.codex_toml_snippet}
                          </pre>
                        </div>
                      </div>
                    </details>
                  </div>
                )}

                {onPairConsumer && onRevokeConsumer && (
                  <PairedConsumersPanel
                    consumers={consumers}
                    vaults={vaults}
                    onPairConsumer={onPairConsumer}
                    onRevokeConsumer={onRevokeConsumer}
                    onPickExeFile={onPickExeFile}
                  />
                )}
              </div>
            </div>
          )}
        </section>

        {/* UPDATES ROW */}
        {onCheckForUpdates && (
          <section className="keeper-settings-group">
            <div className="keeper-settings-group-header">
              <div style={{ display: "flex", alignItems: "center", gap: 11, minWidth: 0, flex: 1 }}>
                <span className="keeper-group-icon-box muted-tone">
                  <ShieldCheckIcon size={16} />
                </span>
                <div className="keeper-group-text">
                  <div className="keeper-group-title">Updates</div>
                  <div className="keeper-group-desc">
                    Check for verified Keeper releases with SHA-256 verification.
                  </div>
                </div>
              </div>
              <button
                type="button"
                className="keeper-btn keeper-btn-sm"
                disabled={checkingUpdates}
                onClick={async () => {
                  setCheckingUpdates(true);
                  setErrorMsg(null);
                  setUpdateApplyResult(null);
                  try {
                    const res = await onCheckForUpdates();
                    setUpdateCheckResult(res);
                  } catch (err) {
                    setErrorMsg(err instanceof Error ? err.message : String(err));
                  } finally {
                    setCheckingUpdates(false);
                  }
                }}
              >
                {checkingUpdates ? "Checking..." : "Check for Updates"}
              </button>
            </div>

            {updateCheckResult && (
              <div
                className="keeper-settings-children"
                style={{ padding: "10px 16px 12px 57px", display: "flex", flexDirection: "column", gap: 8 }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
                  <span
                    className={`keeper-badge ${
                      updateCheckResult.status === "update_available"
                        ? "accent"
                        : updateCheckResult.status === "up_to_date"
                          ? "success"
                          : "muted"
                    }`}
                  >
                    {updateCheckResult.status === "update_available"
                      ? `Update Available (${updateCheckResult.latest_version ?? "new"})`
                      : updateCheckResult.status === "up_to_date"
                        ? "Up to Date"
                        : updateCheckResult.status === "ahead_of_release"
                          ? "Ahead of Release"
                          : "Check Skipped"}
                  </span>
                  <span className="keeper-muted" style={{ fontSize: 12 }}>
                    Installed: v{updateCheckResult.current_version}
                    {updateCheckResult.latest_version
                      ? ` · Latest: v${updateCheckResult.latest_version}`
                      : ""}
                  </span>
                </div>
                <div style={{ fontSize: 12.5 }}>{updateCheckResult.notes}</div>
                {updateCheckResult.status === "update_available" &&
                  updateCheckResult.msi_download_url &&
                  updateCheckResult.msi_sha256 &&
                  onApplyUpdate && (
                    <div>
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-primary keeper-btn-sm"
                        disabled={applyingUpdate}
                        onClick={async () => {
                          if (!updateCheckResult.msi_download_url) return;
                          setApplyingUpdate(true);
                          setErrorMsg(null);
                          try {
                            const applied = await onApplyUpdate(
                              updateCheckResult.msi_download_url,
                              updateCheckResult.msi_sha256 ?? null,
                            );
                            setUpdateApplyResult(applied);
                          } catch (err) {
                            setErrorMsg(err instanceof Error ? err.message : String(err));
                          } finally {
                            setApplyingUpdate(false);
                          }
                        }}
                      >
                        {applyingUpdate ? "Downloading & Verifying..." : "Download & Install Update"}
                      </button>
                    </div>
                  )}
                {updateApplyResult && (
                  <div className="keeper-calm-reassurance">
                    <CheckIcon size={14} />
                    <span>{updateApplyResult.message}</span>
                  </div>
                )}
              </div>
            )}
          </section>
        )}
      </div>

      {confirmAutonomousVault && onSetVaultAutonomousMode && (
        <AutonomousModeModal
          vault={confirmAutonomousVault}
          onCancel={() => setConfirmAutonomousVault(null)}
          onConfirm={async (vaultId, password, interaction) => {
            await onSetVaultAutonomousMode(vaultId, true, password, interaction);
            setConfirmAutonomousVault(null);
          }}
        />
      )}

      {confirmRemoveVault && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveVault(null)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Remove ${confirmRemoveVault.name}`}
            style={{ width: 440 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Remove &ldquo;{confirmRemoveVault.name}&rdquo; from Keeper?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                onClick={() => setConfirmRemoveVault(null)}
                aria-label="Cancel remove vault"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div>
                Keeper will unregister this vault and clear any saved OS keyring password. Your{" "}
                <code>.kdbx</code> file on disk will not be deleted.
              </div>
              <div className="keeper-muted" style={{ fontSize: 12, wordBreak: "break-all" }}>
                {confirmRemoveVault.database_path}
              </div>
            </div>
            <div className="keeper-modal-footer">
              <button
                type="button"
                className="keeper-btn"
                onClick={() => setConfirmRemoveVault(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const id = confirmRemoveVault.id;
                  setConfirmRemoveVault(null);
                  void onRemoveVault(id).catch((err) => {
                    setErrorMsg(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                Remove Vault
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
