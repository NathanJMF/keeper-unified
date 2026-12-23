import React, { useEffect, useMemo, useRef, useState } from "react";
import type {
  ClipboardCopyReceipt,
  CreateEntryInput,
  CreateGroupInput,
  EntryDetail,
  EntryRow,
  GroupNode,
  MoveEntryOutcome,
  MoveEntryToVaultInput,
  TrustedUiInteraction,
  UpdateEntryInput,
  VaultSummary,
} from "../types";
import { humanizeOrigin } from "../utils/ownerPrompt";
import { AutonomousModeModal } from "./AutonomousModeModal";
import { EntryEditorModal } from "./EntryEditorModal";
import {
  ArrowRightLeftIcon,
  ChevronDownIcon,
  ClockIcon,
  CloseIcon,
  CopyIcon,
  EditIcon,
  EntryApiIcon,
  EntryFileshareIcon,
  EntryServerIcon,
  EntryWebsiteIcon,
  EyeIcon,
  EyeOffIcon,
  FolderIcon,
  KeeperBrandMark,
  LockIcon,
  PlusIcon,
  SearchIcon,
  ShieldCheckIcon,
  TrashIcon,
  UnlockIcon,
  VaultUnlockedIcon,
} from "./Icons";
import { MoveEntryModal, type MoveEntryTarget } from "./MoveEntryModal";

interface VaultsViewProps {
  vault: VaultSummary | null;
  allVaults?: VaultSummary[];
  groups?: GroupNode[];
  groupsByVault?: Record<string, GroupNode[]>;
  selectedGroup: GroupNode | null;
  entries: EntryRow[];
  refreshVersion?: number;
  searchQuery: string;
  searchInputRef: React.RefObject<HTMLInputElement>;
  idleAutoLockMinutes?: number | null;
  onSearchChange: (value: string) => void;
  onUnlockVault: (vaultId: string, password: string | null, remember: boolean) => Promise<void>;
  onLockVault: (vaultId: string) => Promise<void>;
  onForgetSavedPassword?: (vaultId: string) => Promise<void>;
  onSetVaultAutoUnlock?: (vaultId: string, enabled: boolean) => Promise<void>;
  onSetVaultAutonomousMode?: (
    vaultId: string,
    enabled: boolean,
    password?: string | null,
    interaction?: TrustedUiInteraction | null,
  ) => Promise<void>;
  onOpenAddVault: () => void;
  onRemoveVault: (vaultId: string) => Promise<void>;
  onLoadDetail: (vaultId: string, entryId: string) => Promise<EntryDetail>;
  onCopyPassword: (vaultId: string, entryId: string) => Promise<ClipboardCopyReceipt>;
  onCopyTotp: (vaultId: string, entryId: string) => Promise<ClipboardCopyReceipt>;
  onCreateEntry?: (input: CreateEntryInput) => Promise<EntryDetail>;
  onUpdateEntry?: (input: UpdateEntryInput) => Promise<EntryDetail>;
  onDeleteEntry?: (vaultId: string, entryId: string) => Promise<void>;
  onMoveEntryToVault?: (input: MoveEntryToVaultInput) => Promise<MoveEntryOutcome>;
  onCreateGroup?: (input: CreateGroupInput) => Promise<GroupNode>;
}

export function formatTableTime(epochSecs: number | null): string {
  if (!epochSecs) return "—";
  const d = new Date(epochSecs * 1000);
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const mo = String(d.getMonth() + 1).padStart(2, "0");
  const yy = String(d.getFullYear()).slice(-2);
  return `${hh}:${mm} · ${dd}-${mo}-${yy}`;
}

export type InferredEntryType = "website" | "api" | "server" | "fileshare";

export function inferEntryType(entry: {
  title?: string;
  url?: string;
  group_path?: string[];
}): InferredEntryType {
  const url = (entry.url ?? "").toLowerCase();
  const title = (entry.title ?? "").toLowerCase();
  const group = (entry.group_path ?? []).join(" ").toLowerCase();
  const combined = `${title} ${url} ${group}`;

  if (
    url.startsWith("ssh://") ||
    /\b(ssh|bastion|server|runner|host|vm|proxmox)\b/.test(combined)
  ) {
    return "server";
  }
  if (/\b(file|fileshare|share|smb|nas|storage|drive)\b/.test(combined)) {
    return "fileshare";
  }
  if (
    url.includes("api.") ||
    /\b(api|token|pat|key|webhook|secret|ci|deploy)\b/.test(combined)
  ) {
    return "api";
  }
  return "website";
}

function renderEntryTypeIcon(type: InferredEntryType, size = 16): React.ReactNode {
  switch (type) {
    case "server":
      return <EntryServerIcon size={size} />;
    case "api":
      return <EntryApiIcon size={size} />;
    case "fileshare":
      return <EntryFileshareIcon size={size} />;
    case "website":
    default:
      return <EntryWebsiteIcon size={size} />;
  }
}

function buildKeeperUri(vaultName: string, groupPath: string[], title: string): string {
  const vaultSlug = vaultName
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-|-$/g, "") || "vault";
  const segments = [...groupPath, title || "Untitled"].map((s) => encodeURIComponent(s));
  return `kp://${vaultSlug}/${segments.join("/")}`;
}

export const VaultsView: React.FC<VaultsViewProps> = ({
  vault,
  allVaults = [],
  groups = [],
  groupsByVault = {},
  selectedGroup,
  entries,
  refreshVersion = 0,
  searchQuery,
  searchInputRef,
  idleAutoLockMinutes = null,
  onSearchChange,
  onUnlockVault,
  onLockVault,
  onForgetSavedPassword,
  onSetVaultAutoUnlock,
  onSetVaultAutonomousMode,
  onOpenAddVault,
  onRemoveVault,
  onLoadDetail,
  onCopyPassword,
  onCopyTotp,
  onCreateEntry,
  onUpdateEntry,
  onDeleteEntry,
  onMoveEntryToVault,
  onCreateGroup,
}) => {
  const [selectedEntryId, setSelectedEntryId] = useState<string | null>(null);
  const [activeDetail, setActiveDetail] = useState<EntryDetail | null>(null);
  const [detailFeedback, setDetailFeedback] = useState<string | null>(null);
  const [unlockPassword, setUnlockPassword] = useState("");
  const [unlockShowPw, setUnlockShowPw] = useState(false);
  const [unlockRemember, setUnlockRemember] = useState(true);
  const [unlockError, setUnlockError] = useState<string | null>(null);
  const [unlockBusy, setUnlockBusy] = useState(false);
  const [confirmRemoveOpen, setConfirmRemoveOpen] = useState(false);
  const [vaultActionError, setVaultActionError] = useState<string | null>(null);
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingEntry, setEditingEntry] = useState<EntryDetail | null>(null);
  const [confirmDeleteEntry, setConfirmDeleteEntry] = useState<EntryDetail | null>(null);
  const [movingEntry, setMovingEntry] = useState<MoveEntryTarget | null>(null);
  const [newGroupOpen, setNewGroupOpen] = useState(false);
  const [newGroupName, setNewGroupName] = useState("");
  const [newGroupError, setNewGroupError] = useState<string | null>(null);
  const [autonomousConfirmOpen, setAutonomousConfirmOpen] = useState(false);
  const [totpTick, setTotpTick] = useState<number>(() => Math.floor(Date.now() / 1000));

  const detailLoadSeqRef = useRef(0);
  const detailRefreshRef = useRef<number>(refreshVersion);
  const loadedKeyRef = useRef<string | null>(null);
  const freshlyCreatedIdRef = useRef<string | null>(null);
  const unlockSessionRef = useRef<number>(0);

  const canMoveAcrossVaults = Boolean(
    onMoveEntryToVault && vault && allVaults.some((v) => v.id !== vault.id),
  );

  const vaultId = vault?.id ?? null;
  const vaultLocked = vault?.locked ?? true;

  // Reset per-vault transient state on vault switch.
  useEffect(() => {
    unlockSessionRef.current += 1;
    freshlyCreatedIdRef.current = null;
    loadedKeyRef.current = null;
    setUnlockPassword("");
    setUnlockShowPw(false);
    setUnlockError(null);
    setUnlockBusy(false);
    setVaultActionError(null);
    setDetailFeedback(null);
    setMovingEntry(null);
  }, [vaultId]);

  useEffect(() => {
    if (!vaultId || vaultLocked) {
      freshlyCreatedIdRef.current = null;
      loadedKeyRef.current = null;
      setMovingEntry(null);
      setActiveDetail(null);
      setSelectedEntryId(null);
    }
  }, [vaultId, vaultLocked]);

  // Live 1s ticker for TOTP remaining seconds ring when viewing an entry with 2FA.
  useEffect(() => {
    if (!activeDetail?.has_totp) return;
    const timer = window.setInterval(() => {
      setTotpTick(Math.floor(Date.now() / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [activeDetail?.has_totp]);

  // Auto-select first entry when switching folder/vault or when entries arrive.
  useEffect(() => {
    if (!vaultId || vaultLocked) return;
    if (entries.length === 0) {
      freshlyCreatedIdRef.current = null;
      loadedKeyRef.current = null;
      setSelectedEntryId(null);
      setActiveDetail(null);
      return;
    }
    if (selectedEntryId && selectedEntryId === freshlyCreatedIdRef.current) {
      return;
    }
    const stillExists = selectedEntryId && entries.some((e) => e.id === selectedEntryId);
    if (!stillExists) {
      setSelectedEntryId(entries[0].id);
    }
  }, [vaultId, vaultLocked, entries, selectedEntryId]);

  // Load inline EntryDetail whenever selectedEntryId or refreshVersion changes.
  useEffect(() => {
    if (!vaultId || vaultLocked || !selectedEntryId || entries.length === 0) {
      return;
    }
    if (selectedEntryId === freshlyCreatedIdRef.current && !entries.some((e) => e.id === selectedEntryId)) {
      return;
    }
    const loadKey = `${vaultId}:${selectedEntryId}:${refreshVersion}`;
    if (loadedKeyRef.current === loadKey) {
      return;
    }
    const seq = ++detailLoadSeqRef.current;
    loadedKeyRef.current = loadKey;
    detailRefreshRef.current = refreshVersion;
    let cancelled = false;
    void Promise.resolve(onLoadDetail(vaultId, selectedEntryId))
      .then((fresh) => {
        if (!cancelled && detailLoadSeqRef.current === seq) {
          setActiveDetail(fresh);
        }
      })
      .catch(() => {
        if (!cancelled && detailLoadSeqRef.current === seq) {
          setActiveDetail(null);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [vaultId, vaultLocked, selectedEntryId, refreshVersion, entries, onLoadDetail]);

  const handleSelectEntry = (row: EntryRow) => {
    freshlyCreatedIdRef.current = null;
    setSelectedEntryId(row.id);
    setDetailFeedback(null);
    const seq = ++detailLoadSeqRef.current;
    loadedKeyRef.current = `${row.vault_id}:${row.id}:${refreshVersion}`;
    detailRefreshRef.current = refreshVersion;
    void Promise.resolve(onLoadDetail(row.vault_id, row.id))
      .then((detail) => {
        if (detailLoadSeqRef.current === seq) {
          setActiveDetail(detail);
        }
      })
      .catch(() => {
        if (detailLoadSeqRef.current === seq) {
          setActiveDetail(null);
        }
      });
  };

  const handleCopyUsername = async (username: string, title: string) => {
    if (!username) return;
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(username);
      }
      setDetailFeedback(`Copied username for ${title || "account"}.`);
    } catch {
      setDetailFeedback("Unable to copy username to clipboard.");
    }
  };

  const handleUnlockFormSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!vault || unlockBusy) return;
    const session = unlockSessionRef.current;
    setUnlockError(null);
    setUnlockBusy(true);
    try {
      const pw = unlockPassword.length > 0 ? unlockPassword : null;
      await onUnlockVault(vault.id, pw, unlockRemember);
      if (unlockSessionRef.current === session) {
        setUnlockPassword("");
      }
    } catch (err) {
      if (unlockSessionRef.current === session) {
        setUnlockError(err instanceof Error ? err.message : String(err));
      }
    } finally {
      if (unlockSessionRef.current === session) {
        setUnlockBusy(false);
      }
    }
  };

  const activeHeading = useMemo(() => {
    if (!vault) return "Vaults";
    if (selectedGroup) return selectedGroup.name;
    return vault.name;
  }, [vault, selectedGroup]);

  const totpRemaining = useMemo(() => {
    if (!activeDetail?.has_totp) return 30;
    const remaining = 30 - (totpTick % 30);
    return remaining > 0 ? remaining : 30;
  }, [activeDetail?.has_totp, totpTick]);

  // Empty state: no vault registered yet
  if (!vault) {
    return (
      <div className="keeper-lock-view">
        <div className="keeper-empty-state">
          <VaultUnlockedIcon size={28} />
          <h3>Add a KeePass vault</h3>
          <p>Register a local encrypted .kdbx database to store accounts and control agent access.</p>
          <button
            type="button"
            className="keeper-btn keeper-btn-primary"
            style={{ marginTop: 6 }}
            onClick={onOpenAddVault}
          >
            <PlusIcon size={14} />
            Add KeePass Vault...
          </button>
        </div>
      </div>
    );
  }

  // Calm centered lock card when the selected vault is locked
  if (vault.locked) {
    return (
      <div className="keeper-lock-view" aria-label={`Locked ${vault.name}`}>
        <div className="keeper-lock-card">
          <div className="keeper-lock-brand">
            <KeeperBrandMark size={56} />
          </div>
          <h2 className="keeper-lock-title">Unlock {vault.name}</h2>
          <p className="keeper-lock-subtitle">
            Your passwords stay encrypted on this device and are never shared in chat.
          </p>

          {vault.startup_unlock_status === "retrying" && (
            <div className="keeper-notice" role="status" style={{ width: "100%", marginBottom: 12 }}>
              <span>Waiting for vault file (SMB retry active)...</span>
            </div>
          )}

          {vault.startup_unlock_status === "failed" && (
            <div
              className="keeper-notice"
              role="status"
              style={{ width: "100%", marginBottom: 12, borderColor: "var(--danger-border)" }}
            >
              <span>Startup auto-unlock failed. Enter your master password below.</span>
            </div>
          )}

          <form className="keeper-lock-form" onSubmit={(e) => void handleUnlockFormSubmit(e)}>
            {!vault.has_saved_password || unlockError ? (
              <div>
                <label className="keeper-field-label" htmlFor="vaultUnlockPassword">
                  Vault password
                </label>
                <div className="keeper-password-wrap">
                  <input
                    id="vaultUnlockPassword"
                    type={unlockShowPw ? "text" : "password"}
                    className="keeper-input"
                    value={unlockPassword}
                    disabled={unlockBusy}
                    onChange={(e) => setUnlockPassword(e.target.value)}
                    placeholder="Enter database password"
                    autoComplete="current-password"
                  />
                  <button
                    type="button"
                    className="keeper-password-toggle"
                    aria-label={unlockShowPw ? "Hide password" : "Show password"}
                    onClick={() => setUnlockShowPw((prev) => !prev)}
                  >
                    {unlockShowPw ? <EyeOffIcon size={15} /> : <EyeIcon size={15} />}
                  </button>
                </div>
              </div>
            ) : null}

            <label className="keeper-checkbox-row">
              <input
                type="checkbox"
                checked={unlockRemember}
                disabled={unlockBusy}
                onChange={(e) => setUnlockRemember(e.target.checked)}
              />
              <span>Remember password in system keyring</span>
            </label>

            {unlockError && (
              <div className="keeper-owner-error" role="alert">
                <span>{unlockError}</span>
              </div>
            )}

            <button
              type="submit"
              className="keeper-btn keeper-btn-primary"
              style={{ width: "100%", height: 38 }}
              disabled={unlockBusy}
            >
              <UnlockIcon size={15} />
              {unlockBusy ? "Unlocking…" : `Unlock ${vault.name}`}
            </button>
          </form>

          <div className="keeper-lock-meta">
            <span>{vault.name}</span>
            <span>·</span>
            <span>
              {idleAutoLockMinutes
                ? `Auto-locks after ${idleAutoLockMinutes} min idle`
                : "Stays unlocked until you lock"}
            </span>
          </div>

          <div style={{ display: "flex", gap: 6, marginTop: 10 }}>
            {vault.has_saved_password && onForgetSavedPassword && (
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                onClick={() => {
                  setUnlockError(null);
                  void onForgetSavedPassword(vault.id).catch((err) => {
                    setUnlockError(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                Forget Saved Password
              </button>
            )}
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet keeper-btn-sm"
              onClick={() => setConfirmRemoveOpen(true)}
            >
              Remove
            </button>
          </div>
        </div>

        {confirmRemoveOpen && (
          <div className="keeper-modal-backdrop" onClick={() => setConfirmRemoveOpen(false)}>
            <div
              className="keeper-modal"
              role="dialog"
              aria-modal="true"
              aria-label={`Remove ${vault.name}`}
              style={{ width: 440 }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="keeper-modal-header">
                <strong>Remove &ldquo;{vault.name}&rdquo; from Keeper?</strong>
                <button
                  type="button"
                  className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                  onClick={() => setConfirmRemoveOpen(false)}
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
                  {vault.database_path}
                </div>
              </div>
              <div className="keeper-modal-footer">
                <button type="button" className="keeper-btn" onClick={() => setConfirmRemoveOpen(false)}>
                  Cancel
                </button>
                <button
                  type="button"
                  className="keeper-btn keeper-btn-danger"
                  onClick={() => {
                    const id = vault.id;
                    setConfirmRemoveOpen(false);
                    void onRemoveVault(id).catch((err) => {
                      setVaultActionError(err instanceof Error ? err.message : String(err));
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
  }

  // Unlocked 2-pane content area (Middle Entry List + Right Inline Detail)
  const detailType = activeDetail ? inferEntryType(activeDetail) : "website";
  const detailCrumb = activeDetail
    ? [vault.name, ...activeDetail.group_path].filter(Boolean).join(" / ")
    : vault.name;
  const displayDomain = activeDetail?.url ? humanizeOrigin(activeDetail.url).displayText : "";

  const permissionCard = (() => {
    if (!activeDetail) return null;
    if (activeDetail.agent_denied) {
      return {
        tone: "muted-tone",
        title: "Personal only · Hidden from agents",
        sub: "Tagged agent:deny so assistants cannot discover or request this account.",
      };
    }
    if (vault.autonomous_sandbox) {
      return {
        tone: "caution",
        title: "Autonomous Sandbox · Zero-popup agent access",
        sub: "Agents can use this account through Keeper's broker with zero popups while secrets stay hidden.",
      };
    }
    if (activeDetail.keeper_origins && activeDetail.keeper_origins.length > 0) {
      const originLabel = activeDetail.keeper_origins
        .map((o) => humanizeOrigin(o).displayText)
        .join(", ");
      return {
        tone: "",
        title: `Origin-locked to ${originLabel}`,
        sub: "Your assistant can sign in only on approved destinations without ever seeing your password.",
      };
    }
    return {
      tone: "",
      title: "Protected in your encrypted vault",
      sub: "Keeper prompts before an agent uses this login and never exposes passwords to chat.",
    };
  })();

  return (
    <div className="keeper-vault-workspace">
      {/* Middle Column: Entry List (256px) */}
      <section className="keeper-entry-list-col" aria-label="Saved Accounts">
        <div className="keeper-list-header">
          <div className="keeper-list-title-row">
            <h2 className="keeper-list-heading" title={activeHeading}>
              {activeHeading}
            </h2>
            <div style={{ display: "flex", alignItems: "center", gap: 4, flexShrink: 0 }}>
              {onCreateGroup && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                  title="New Folder"
                  aria-label="+ New Folder"
                  onClick={() => {
                    setNewGroupName("");
                    setNewGroupError(null);
                    setNewGroupOpen(true);
                  }}
                >
                  <FolderIcon size={14} />
                </button>
              )}
              {onCreateEntry && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-primary keeper-btn-sm"
                  onClick={() => {
                    setEditingEntry(null);
                    setEditorOpen(true);
                  }}
                >
                  <PlusIcon size={13} />
                  Add Account
                </button>
              )}
            </div>
          </div>

          <div className="keeper-search-box">
            <span className="keeper-search-box-icon">
              <SearchIcon size={14} />
            </span>
            <input
              ref={searchInputRef}
              type="search"
              placeholder="Search accounts or websites..."
              value={searchQuery}
              onChange={(e) => onSearchChange(e.target.value)}
              aria-label="Filter Entries"
            />
          </div>
        </div>

        <div className="keeper-entry-list" role="listbox" aria-label="Accounts">
          {entries.length === 0 ? (
            <div className="keeper-empty-state">
              <SearchIcon size={22} />
              <h3>No accounts found</h3>
              <p>
                {searchQuery.trim()
                  ? "Try a different search term or clear your filter."
                  : "Add your first account to this folder."}
              </p>
            </div>
          ) : (
            entries.map((row) => {
              const isSelected = row.id === selectedEntryId;
              const entryType = inferEntryType(row);
              return (
                <button
                  key={row.id}
                  type="button"
                  role="option"
                  aria-selected={isSelected}
                  className={`keeper-entry-item${isSelected ? " selected" : ""}`}
                  onClick={() => handleSelectEntry(row)}
                >
                  <span className="keeper-entry-avatar">{renderEntryTypeIcon(entryType, 16)}</span>
                  <span className="keeper-entry-meta">
                    <span className="keeper-entry-title">
                      <span className="keeper-entry-title-text">
                        {row.title || "(Untitled entry)"}
                      </span>
                      {row.has_totp && <span className="keeper-quiet-tag">2FA</span>}
                    </span>
                    <span className="keeper-entry-sub">{row.username || row.url || "No username"}</span>
                  </span>
                </button>
              );
            })
          )}
        </div>
      </section>

      {/* Right Column: Inline Entry Detail (max-width: 540px) */}
      <div className="keeper-detail-col" aria-label="Entry Details">
        <div className="keeper-detail-inner">
          {vault.autonomous_sandbox && (
            <div className="keeper-autonomous-banner" role="status">
              <div>
                <div className="keeper-autonomous-banner-title">Autonomous Sandbox Vault</div>
                <div style={{ marginTop: 2 }}>
                  Approved Tier 1 and non-interpreter Tier 2 requests targeting{" "}
                  <strong>{vault.name}</strong> run without pop-ups while secrets stay hidden.
                </div>
              </div>
              {onSetVaultAutonomousMode && (
                <button
                  type="button"
                  className="keeper-btn keeper-btn-sm"
                  style={{ flexShrink: 0 }}
                  onClick={() => {
                    setVaultActionError(null);
                    void onSetVaultAutonomousMode(vault.id, false, null).catch((err) => {
                      setVaultActionError(err instanceof Error ? err.message : String(err));
                    });
                  }}
                >
                  Disable
                </button>
              )}
            </div>
          )}

          {vaultActionError && (
            <div className="keeper-owner-error" role="alert">
              <span style={{ flex: 1 }}>{vaultActionError}</span>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                onClick={() => setVaultActionError(null)}
              >
                Dismiss
              </button>
            </div>
          )}

          {activeDetail ? (
            <>
              <div className="keeper-detail-header">
                <div className="keeper-detail-crumb" title={detailCrumb}>
                  {detailCrumb}
                </div>
                <div className="keeper-detail-header-row">
                  <div className="keeper-detail-identity">
                    <div className="keeper-detail-avatar">{renderEntryTypeIcon(detailType, 20)}</div>
                    <h2 className="keeper-detail-name">
                      {activeDetail.title || "(Untitled entry)"}
                    </h2>
                  </div>

                  <div className="keeper-detail-quick-actions">
                    {activeDetail.username && (
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-sm"
                        onClick={() =>
                          void handleCopyUsername(activeDetail.username, activeDetail.title)
                        }
                      >
                        <CopyIcon size={13} />
                        Copy Login
                      </button>
                    )}
                    {onUpdateEntry && (
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                        aria-label="Edit Entry"
                        onClick={() => {
                          setEditingEntry(activeDetail);
                          setEditorOpen(true);
                        }}
                      >
                        <EditIcon size={13} />
                        Edit
                      </button>
                    )}
                    {canMoveAcrossVaults && (
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                        aria-label={`Move ${activeDetail.title || "entry"} to another vault`}
                        onClick={() =>
                          setMovingEntry({
                            id: activeDetail.id,
                            vault_id: activeDetail.vault_id,
                            title: activeDetail.title,
                            username: activeDetail.username,
                          })
                        }
                      >
                        <ArrowRightLeftIcon size={13} />
                        Move
                      </button>
                    )}
                    {onDeleteEntry && (
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-deny keeper-btn-sm"
                        aria-label="Delete"
                        onClick={() => setConfirmDeleteEntry(activeDetail)}
                      >
                        <TrashIcon size={13} />
                        Delete
                      </button>
                    )}
                  </div>
                </div>
              </div>

              {detailFeedback && (
                <div className="keeper-notice" role="status">
                  <span>{detailFeedback}</span>
                  <button
                    type="button"
                    className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                    onClick={() => setDetailFeedback(null)}
                  >
                    Dismiss
                  </button>
                </div>
              )}

              <div className="keeper-detail-card">
                <div className="keeper-field-row">
                  <div className="keeper-field-info">
                    <div className="keeper-field-k">Username or email</div>
                    <div className="keeper-field-v">{activeDetail.username || "—"}</div>
                  </div>
                  {activeDetail.username && (
                    <div className="keeper-field-actions">
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                        onClick={() =>
                          void handleCopyUsername(activeDetail.username, activeDetail.title)
                        }
                      >
                        <CopyIcon size={13} />
                        Copy
                      </button>
                    </div>
                  )}
                </div>

                {/* STRICT ZERO-PLAINTEXT-IN-WEBVIEW INVARIANT: Password stays masked with native Rust copy */}
                <div className="keeper-field-row">
                  <div className="keeper-field-info">
                    <div className="keeper-field-k">Password</div>
                    <div className="keeper-field-v mono" data-testid="masked-password-value">
                      {activeDetail.has_password ? "••••••••••••" : "Not set"}
                    </div>
                  </div>
                  <div className="keeper-field-actions">
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                      aria-label="Copy Password"
                      disabled={!activeDetail.has_password}
                      onClick={async () => {
                        try {
                          const receipt = await onCopyPassword(
                            activeDetail.vault_id,
                            activeDetail.id,
                          );
                          setDetailFeedback(receipt.message);
                        } catch (err) {
                          setDetailFeedback(err instanceof Error ? err.message : String(err));
                        }
                      }}
                    >
                      <CopyIcon size={13} />
                      Copy
                    </button>
                  </div>
                </div>

                {activeDetail.has_totp && (
                  <div className="keeper-field-row">
                    <div className="keeper-field-info">
                      <div className="keeper-field-k">One-time verification code (2FA)</div>
                      <div className="keeper-field-v mono">••• •••</div>
                    </div>
                    <div className="keeper-field-actions">
                      <span className="keeper-otp-ring">
                        <ClockIcon size={12} />
                        <span>{totpRemaining}s</span>
                      </span>
                      <button
                        type="button"
                        className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                        aria-label="Copy TOTP"
                        onClick={async () => {
                          try {
                            const receipt = await onCopyTotp(
                              activeDetail.vault_id,
                              activeDetail.id,
                            );
                            setDetailFeedback(receipt.message);
                          } catch (err) {
                            setDetailFeedback(err instanceof Error ? err.message : String(err));
                          }
                        }}
                      >
                        <CopyIcon size={13} />
                        Copy
                      </button>
                    </div>
                  </div>
                )}

                {activeDetail.url && (
                  <div className="keeper-field-row">
                    <div className="keeper-field-info">
                      <div className="keeper-field-k">Website</div>
                      <div className="keeper-field-v" title={activeDetail.url}>
                        {displayDomain || activeDetail.url}
                      </div>
                    </div>
                  </div>
                )}

                {activeDetail.notes && (
                  <div className="keeper-field-row">
                    <div className="keeper-field-info">
                      <div className="keeper-field-k">Notes</div>
                      <div className="keeper-field-v multiline">{activeDetail.notes}</div>
                    </div>
                  </div>
                )}
              </div>

              {permissionCard && (
                <div className={`keeper-permission-card ${permissionCard.tone}`}>
                  <div className="keeper-permission-icon">
                    {activeDetail.agent_denied ? (
                      <LockIcon size={15} />
                    ) : (
                      <ShieldCheckIcon size={15} />
                    )}
                  </div>
                  <div>
                    <div className="keeper-permission-title">{permissionCard.title}</div>
                    <div className="keeper-permission-sub">{permissionCard.sub}</div>
                  </div>
                </div>
              )}

              <details className="keeper-tech-disclosure">
                <summary>
                  <span>Technical details</span>
                  <ChevronDownIcon size={13} />
                </summary>
                <div className="keeper-tech-body">
                  <span className="keeper-tech-k">Keeper URI</span>
                  <span className="keeper-tech-v">
                    {buildKeeperUri(vault.name, activeDetail.group_path, activeDetail.title)}
                  </span>

                  <span className="keeper-tech-k">Entry ID</span>
                  <span className="keeper-tech-v">{activeDetail.id}</span>

                  <span className="keeper-tech-k">Origin lock</span>
                  <span className="keeper-tech-v">
                    {activeDetail.keeper_origins && activeDetail.keeper_origins.length > 0
                      ? activeDetail.keeper_origins.join(", ")
                      : activeDetail.url || "None"}
                  </span>

                  <span className="keeper-tech-k">Last used</span>
                  <span className="keeper-tech-v">
                    {formatTableTime(activeDetail.modified_at ?? activeDetail.created_at)}
                  </span>

                  <span className="keeper-tech-k">Agent Policy</span>
                  <span className="keeper-tech-v">
                    {activeDetail.agent_denied
                      ? "agent:deny (hidden)"
                      : activeDetail.keeper_tier
                        ? `tier=${activeDetail.keeper_tier}`
                        : "Auto"}
                  </span>

                  {activeDetail.keeper_env_map &&
                    Object.keys(activeDetail.keeper_env_map).length > 0 && (
                      <>
                        <span className="keeper-tech-k">Env Map</span>
                        <span className="keeper-tech-v">
                          {Object.entries(activeDetail.keeper_env_map)
                            .map(([k, v]) => `${k}=${v}`)
                            .join(", ")}
                        </span>
                      </>
                    )}

                  {activeDetail.custom_attribute_keys.length > 0 && (
                    <>
                      <span className="keeper-tech-k">Attributes</span>
                      <span className="keeper-tech-v">
                        {activeDetail.custom_attribute_keys.join(", ")}
                      </span>
                    </>
                  )}

                  {activeDetail.attachments.length > 0 && (
                    <>
                      <span className="keeper-tech-k">Attachments</span>
                      <span className="keeper-tech-v">{activeDetail.attachments.join(", ")}</span>
                    </>
                  )}

                  {activeDetail.actions.length > 0 && (
                    <>
                      <span className="keeper-tech-k">Actions</span>
                      <span className="keeper-tech-v">
                        {activeDetail.actions.map((a) => `${a.name} (${a.kind_label})`).join("; ")}
                      </span>
                    </>
                  )}
                </div>
              </details>
            </>
          ) : (
            <div className="keeper-empty-state">
              <VaultUnlockedIcon size={28} />
              <h3>Select an account</h3>
              <p>Choose an account from the list to copy credentials or inspect agent permissions.</p>
            </div>
          )}

          {/* Subtle vault lifecycle footer row only when lock/auto-unlock/sandbox controls are passed */}
          <div className="keeper-detail-vault-footer">
            {onSetVaultAutoUnlock && (
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-sm"
                onClick={() => {
                  setVaultActionError(null);
                  void onSetVaultAutoUnlock(vault.id, !vault.auto_unlock_on_startup).catch((err) => {
                    setVaultActionError(err instanceof Error ? err.message : String(err));
                  });
                }}
              >
                {vault.auto_unlock_on_startup ? "Auto-unlock: On" : "Auto-unlock: Off"}
              </button>
            )}
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet keeper-btn-sm"
              onClick={() => void onLockVault(vault.id)}
            >
              <LockIcon size={13} />
              Lock Vault
            </button>
          </div>
        </div>
      </div>

      {autonomousConfirmOpen && onSetVaultAutonomousMode && (
        <AutonomousModeModal
          vault={vault}
          onCancel={() => setAutonomousConfirmOpen(false)}
          onConfirm={async (id, password, interaction) => {
            await onSetVaultAutonomousMode(id, true, password, interaction);
            setAutonomousConfirmOpen(false);
          }}
        />
      )}

      {editorOpen && onCreateEntry && onUpdateEntry && (
        <EntryEditorModal
          vaultId={vault.id}
          vaultName={vault.name}
          groups={groups}
          defaultGroupId={selectedGroup?.id ?? null}
          editingEntry={editingEntry}
          onClose={() => {
            setEditorOpen(false);
            setEditingEntry(null);
          }}
          onCreate={async (input) => {
            const created = await onCreateEntry(input);
            freshlyCreatedIdRef.current = created.id;
            loadedKeyRef.current = `${created.vault_id}:${created.id}:${refreshVersion}`;
            detailRefreshRef.current = refreshVersion;
            setSelectedEntryId(created.id);
            setActiveDetail(created);
            setDetailFeedback("Account created and saved to vault.");
          }}
          onUpdate={async (input) => {
            const updated = await onUpdateEntry(input);
            loadedKeyRef.current = `${updated.vault_id}:${updated.id}:${refreshVersion}`;
            detailRefreshRef.current = refreshVersion;
            setActiveDetail(updated);
            setDetailFeedback("Changes saved to vault.");
          }}
        />
      )}

      {movingEntry && onMoveEntryToVault && (
        <MoveEntryModal
          entry={movingEntry}
          sourceVault={vault}
          allVaults={allVaults}
          groupsByVault={groupsByVault}
          onCancel={() => setMovingEntry(null)}
          onConfirm={async (input) => {
            const outcome = await onMoveEntryToVault(input);
            setMovingEntry((curr) => (curr?.id === input.entry_id ? null : curr));
            if (outcome.source_deleted) {
              setActiveDetail((curr) => (curr?.id === input.entry_id ? null : curr));
              setSelectedEntryId((curr) => (curr === input.entry_id ? null : curr));
            } else {
              setDetailFeedback(outcome.message);
            }
          }}
        />
      )}

      {confirmDeleteEntry && onDeleteEntry && (
        <div className="keeper-modal-backdrop" onClick={() => setConfirmDeleteEntry(null)}>
          <div
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Delete ${confirmDeleteEntry.title}`}
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="keeper-modal-header">
              <strong>Delete &ldquo;{confirmDeleteEntry.title}&rdquo;?</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                onClick={() => setConfirmDeleteEntry(null)}
                aria-label="Cancel delete entry"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <div>
                This permanently deletes the entry from the vault and saves the database. This
                action cannot be undone.
              </div>
            </div>
            <div className="keeper-modal-footer">
              <button
                type="button"
                className="keeper-btn"
                onClick={() => setConfirmDeleteEntry(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="keeper-btn keeper-btn-danger"
                onClick={() => {
                  const target = confirmDeleteEntry;
                  setConfirmDeleteEntry(null);
                  void onDeleteEntry(target.vault_id, target.id)
                    .then(() => {
                      setActiveDetail(null);
                      setSelectedEntryId(null);
                    })
                    .catch((err) => {
                      setVaultActionError(err instanceof Error ? err.message : String(err));
                    });
                }}
              >
                Delete Entry
              </button>
            </div>
          </div>
        </div>
      )}

      {newGroupOpen && onCreateGroup && (
        <div className="keeper-modal-backdrop" onClick={() => setNewGroupOpen(false)}>
          <form
            className="keeper-modal"
            role="dialog"
            aria-modal="true"
            aria-label="New Folder"
            style={{ width: 420 }}
            onClick={(e) => e.stopPropagation()}
            onSubmit={async (e) => {
              e.preventDefault();
              const trimmed = newGroupName.trim();
              if (!trimmed) {
                setNewGroupError("Folder name is required.");
                return;
              }
              try {
                await onCreateGroup({
                  vault_id: vault.id,
                  parent_id: selectedGroup?.id ?? null,
                  name: trimmed,
                });
                setNewGroupOpen(false);
              } catch (err) {
                setNewGroupError(err instanceof Error ? err.message : String(err));
              }
            }}
          >
            <div className="keeper-modal-header">
              <strong>New Folder{selectedGroup ? ` in ${selectedGroup.name}` : ""}</strong>
              <button
                type="button"
                className="keeper-btn keeper-btn-quiet keeper-btn-icon"
                onClick={() => setNewGroupOpen(false)}
                aria-label="Close New Folder"
              >
                <CloseIcon size={15} />
              </button>
            </div>
            <div className="keeper-modal-body">
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-field-label" style={{ marginBottom: 0 }}>
                  Folder Name
                </span>
                <input
                  type="text"
                  autoFocus
                  className="keeper-input"
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  placeholder="e.g. Production APIs"
                />
              </label>
              {newGroupError && (
                <div className="keeper-owner-error" role="alert">
                  {newGroupError}
                </div>
              )}
            </div>
            <div className="keeper-modal-footer">
              <button type="button" className="keeper-btn" onClick={() => setNewGroupOpen(false)}>
                Cancel
              </button>
              <button type="submit" className="keeper-btn keeper-btn-primary">
                Create Folder
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
