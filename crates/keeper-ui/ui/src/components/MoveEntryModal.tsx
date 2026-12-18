import React, { useEffect, useMemo, useRef, useState } from "react";
import type {
  GroupNode,
  MoveEntryToVaultInput,
  TrustedUiInteraction,
  VaultSummary,
} from "../types";
import { AlertIcon, ArrowRightLeftIcon, CloseIcon } from "./Icons";

interface FlatGroupOption {
  id: string;
  label: string;
}

function flattenGroups(nodes: GroupNode[]): FlatGroupOption[] {
  const out: FlatGroupOption[] = [];
  const walk = (items: GroupNode[]) => {
    for (const node of items) {
      out.push({
        id: node.id,
        label: node.path.join(" / ") || node.name || "Root",
      });
      if (node.children.length > 0) {
        walk(node.children);
      }
    }
  };
  walk(nodes);
  return out;
}

export interface MoveEntryTarget {
  id: string;
  vault_id: string;
  title: string;
  username?: string;
}

export interface MoveEntryModalProps {
  entry: MoveEntryTarget;
  sourceVault: VaultSummary;
  allVaults: VaultSummary[];
  groupsByVault: Record<string, GroupNode[]>;
  onCancel: () => void;
  onConfirm: (input: MoveEntryToVaultInput) => Promise<void>;
}

export const MoveEntryModal: React.FC<MoveEntryModalProps> = ({
  entry,
  sourceVault,
  allVaults,
  groupsByVault,
  onCancel,
  onConfirm,
}) => {
  const otherVaults = useMemo(
    () => allVaults.filter((v) => v.id !== sourceVault.id),
    [allVaults, sourceVault.id],
  );
  const firstUnlocked = useMemo(
    () => otherVaults.find((v) => !v.locked) ?? null,
    [otherVaults],
  );

  const [targetVaultId, setTargetVaultId] = useState<string>(firstUnlocked?.id ?? "");
  const [targetGroupId, setTargetGroupId] = useState<string>("");
  const [copyOnly, setCopyOnly] = useState<boolean>(false);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const openedAtRef = useRef<number>(performance.now());
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; ts: number } | null>(
    null,
  );

  useEffect(() => {
    openedAtRef.current = performance.now();
    pointerProofRef.current = null;
  }, [entry.id, sourceVault.id]);

  // Keep targetVaultId valid if vault lock states refresh while modal is open.
  useEffect(() => {
    const selected = otherVaults.find((v) => v.id === targetVaultId && !v.locked);
    if (!selected) {
      setTargetVaultId(firstUnlocked?.id ?? "");
      setTargetGroupId("");
    }
  }, [otherVaults, targetVaultId, firstUnlocked?.id]);

  const targetVault = useMemo(
    () => otherVaults.find((v) => v.id === targetVaultId && !v.locked) ?? null,
    [otherVaults, targetVaultId],
  );

  const targetGroups = useMemo(
    () => (targetVault ? flattenGroups(groupsByVault[targetVault.id] ?? []) : []),
    [groupsByVault, targetVault],
  );

  useEffect(() => {
    if (targetGroupId && !targetGroups.some((g) => g.id === targetGroupId)) {
      setTargetGroupId("");
    }
  }, [targetGroupId, targetGroups]);

  const isPromotingToAutonomous = Boolean(
    !sourceVault.autonomous_sandbox && targetVault?.autonomous_sandbox,
  );

  // Reset keyboard settle timer whenever the Guarded -> Autonomous warning newly appears.
  useEffect(() => {
    if (isPromotingToAutonomous) {
      openedAtRef.current = performance.now();
      pointerProofRef.current = null;
    }
  }, [isPromotingToAutonomous, targetVault?.id]);

  const handleClose = () => {
    if (submitting) return;
    setError(null);
    onCancel();
  };

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !submitting) {
        e.preventDefault();
        setError(null);
        onCancel();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [submitting, onCancel]);

  const recordPointerUp = (e: React.PointerEvent<HTMLButtonElement>) => {
    pointerProofRef.current = {
      isTrusted: Boolean(e.nativeEvent.isTrusted),
      pointerType: e.nativeEvent.pointerType || "mouse",
      ts: performance.now(),
    };
  };

  const recordButtonClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    const native = e.nativeEvent as Partial<PointerEvent> & { detail?: number };
    const pt =
      typeof native.pointerType === "string" && native.pointerType
        ? native.pointerType
        : typeof native.detail === "number" && native.detail > 0
          ? "mouse"
          : "";
    if (pt) {
      pointerProofRef.current = {
        isTrusted: Boolean(e.nativeEvent.isTrusted),
        pointerType: pt,
        ts: performance.now(),
      };
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    if (!targetVault) {
      setError("Unlock a destination vault first to transfer this entry.");
      return;
    }

    const now = performance.now();
    const recent = pointerProofRef.current;
    pointerProofRef.current = null;
    const hasRecentPointer = recent !== null && now - recent.ts < 800;
    const rawPointerType = hasRecentPointer ? recent.pointerType : "";
    const interactionType =
      rawPointerType === "mouse" ||
      rawPointerType === "pointer" ||
      rawPointerType === "touch" ||
      rawPointerType === "pen"
        ? "pointer"
        : "keyboard";
    const interaction: TrustedUiInteraction = {
      interaction_type: interactionType,
      settle_elapsed_ms: Math.max(0, Math.round(now - openedAtRef.current)),
      is_trusted: Boolean(e.nativeEvent.isTrusted) && (!hasRecentPointer || recent.isTrusted),
    };

    setError(null);
    setSubmitting(true);
    try {
      await onConfirm({
        source_vault_id: sourceVault.id,
        entry_id: entry.id,
        target_vault_id: targetVault.id,
        target_group_id: targetGroupId || null,
        copy_only: copyOnly,
        // Only send trusted interaction provenance when the amber warning banner was actually shown.
        interaction: isPromotingToAutonomous ? interaction : null,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const entryLabel = entry.title.trim() || "(Untitled entry)";

  return (
    <div className="keeper-modal-backdrop" onClick={handleClose}>
      <form
        className="keeper-modal"
        role="dialog"
        aria-modal="true"
        aria-label={`Move ${entryLabel} to another vault`}
        style={{ width: 500 }}
        onClick={(e) => e.stopPropagation()}
        onSubmit={handleSubmit}
      >
        <div className="keeper-modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <ArrowRightLeftIcon size={16} />
            <strong>{copyOnly ? "Copy Entry to Another Vault" : "Move Entry to Another Vault"}</strong>
          </div>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            aria-label="Close Move Entry dialog"
            disabled={submitting}
            onClick={handleClose}
          >
            <CloseIcon size={15} />
          </button>
        </div>

        <div className="keeper-modal-body">
          <div className="keeper-event-section">
            <div className="keeper-facts-grid">
              <span className="keeper-facts-label">Entry</span>
              <span style={{ fontWeight: 600 }}>{entryLabel}</span>
              <span className="keeper-facts-label">From Vault</span>
              <span>
                {sourceVault.name}
                {sourceVault.autonomous_sandbox && (
                  <span
                    className="keeper-badge autonomous"
                    style={{ marginLeft: 8, fontSize: 10.5 }}
                  >
                    Autonomous
                  </span>
                )}
              </span>
            </div>
          </div>

          {otherVaults.length === 0 ? (
            <div className="keeper-notice">
              Add another KeePass vault first before moving entries between vaults.
            </div>
          ) : !firstUnlocked ? (
            <div className="keeper-notice">
              All other registered vaults are currently locked. Unlock the destination vault first,
              then try again.
            </div>
          ) : (
            <>
              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Destination Vault</span>
                <select
                  className="keeper-select"
                  aria-label="Destination Vault"
                  value={targetVaultId}
                  disabled={submitting}
                  onChange={(e) => {
                    openedAtRef.current = performance.now();
                    pointerProofRef.current = null;
                    setTargetVaultId(e.target.value);
                    setTargetGroupId("");
                    setError(null);
                  }}
                >
                  {otherVaults.map((v) => (
                    <option key={v.id} value={v.id} disabled={v.locked}>
                      {v.name}
                      {v.locked
                        ? " (Locked — unlock first)"
                        : v.autonomous_sandbox
                          ? " (Autonomous Sandbox)"
                          : ""}
                    </option>
                  ))}
                </select>
              </label>

              <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <span className="keeper-muted">Destination Folder</span>
                <select
                  className="keeper-select"
                  aria-label="Destination Folder"
                  value={targetGroupId}
                  disabled={submitting || !targetVault}
                  onChange={(e) => setTargetGroupId(e.target.value)}
                >
                  <option value="">Top Level (Vault Root)</option>
                  {targetGroups.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.label}
                    </option>
                  ))}
                </select>
              </label>

              <label style={{ display: "flex", alignItems: "center", gap: 8, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={copyOnly}
                  disabled={submitting}
                  onChange={(e) => setCopyOnly(e.target.checked)}
                />
                <span>Keep a copy in &ldquo;{sourceVault.name}&rdquo; (copy instead of move)</span>
              </label>

              {isPromotingToAutonomous && targetVault && (
                <div className="keeper-autonomous-banner" role="alert">
                  <AlertIcon size={18} />
                  <div>
                    <div className="keeper-autonomous-banner-title">
                      {copyOnly
                        ? "Copying into Autonomous Sandbox Vault"
                        : "Moving into Autonomous Sandbox Vault"}
                    </div>
                    <div style={{ marginTop: 3 }}>
                      <strong>{targetVault.name}</strong> has Autonomous Sandbox Mode enabled.
                      Agents can use entries in this vault without interactive approval pop-ups
                      (unless the entry carries <code>agent:deny</code>).
                    </div>
                  </div>
                </div>
              )}

              <div className="keeper-muted" style={{ fontSize: 12 }}>
                Password, TOTP, custom fields, policy hints, and attachments transfer directly inside
                the encrypted backend without touching the clipboard.
              </div>
            </>
          )}

          {error && (
            <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
              {error}
            </div>
          )}
        </div>

        <div className="keeper-modal-footer">
          <button
            type="button"
            className="keeper-btn"
            onClick={handleClose}
            disabled={submitting}
          >
            Cancel
          </button>
          <button
            type="submit"
            className="keeper-btn keeper-btn-primary"
            disabled={submitting || !targetVault}
            onPointerUp={recordPointerUp}
            onClick={recordButtonClick}
          >
            {submitting
              ? copyOnly
                ? "Copying…"
                : "Moving…"
              : copyOnly
                ? "Copy Entry"
                : "Move Entry"}
          </button>
        </div>
      </form>
    </div>
  );
};
