import React, { useEffect, useRef, useState } from "react";
import type { TrustedUiInteraction, VaultSummary } from "../types";
import { AlertIcon, CloseIcon } from "./Icons";

export interface AutonomousModeModalProps {
  vault: VaultSummary;
  onCancel: () => void;
  onConfirm: (
    vaultId: string,
    password: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<void>;
}

export const AutonomousModeModal: React.FC<AutonomousModeModalProps> = ({
  vault,
  onCancel,
  onConfirm,
}) => {
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const openedAtRef = useRef<number>(performance.now());
  const pointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; ts: number } | null>(
    null,
  );

  useEffect(() => {
    openedAtRef.current = performance.now();
    pointerProofRef.current = null;
    return () => {
      setPassword("");
    };
  }, [vault.id]);

  const handleClose = () => {
    setPassword("");
    setError(null);
    onCancel();
  };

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
    if (!password) {
      setError("Enter this vault's master password to enable Autonomous Sandbox Mode.");
      return;
    }
    const now = performance.now();
    const recent = pointerProofRef.current;
    pointerProofRef.current = null;
    const hasRecentPointer = recent !== null && now - recent.ts < 800;
    const rawPointerType = hasRecentPointer ? recent.pointerType : "";
    const interactionType =
      rawPointerType === "mouse" || rawPointerType === "pointer"
        ? "pointer"
        : rawPointerType === "touch" || rawPointerType === "pen"
          ? rawPointerType
          : "keyboard";
    const interaction: TrustedUiInteraction = {
      interaction_type: interactionType,
      settle_elapsed_ms: Math.max(0, Math.round(now - openedAtRef.current)),
      is_trusted:
        Boolean(e.nativeEvent.isTrusted) && (!hasRecentPointer || recent.isTrusted),
    };

    setError(null);
    setSubmitting(true);
    const submittedPassword = password;
    try {
      await onConfirm(vault.id, submittedPassword, interaction);
      setPassword("");
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="keeper-modal-backdrop" onClick={handleClose}>
      <form
        className="keeper-modal"
        role="dialog"
        aria-modal="true"
        aria-label={`Enable Autonomous Sandbox Mode for ${vault.name}`}
        style={{ width: 520 }}
        onClick={(e) => e.stopPropagation()}
        onSubmit={handleSubmit}
      >
        <div className="keeper-modal-header">
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <AlertIcon size={17} />
            <strong>Enable Autonomous Sandbox Mode</strong>
          </div>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            aria-label="Close Autonomous Mode dialog"
            onClick={handleClose}
          >
            <CloseIcon size={15} />
          </button>
        </div>

        <div className="keeper-modal-body">
          <div className="keeper-autonomous-banner">
            <AlertIcon size={18} />
            <div>
              <div className="keeper-autonomous-banner-title">
                Vault: {vault.name}
              </div>
              <div style={{ marginTop: 4 }}>
                Enabling Autonomous Sandbox Mode grants <strong>zero-popup agent access</strong> for{" "}
                <strong>this vault only</strong>. Keep personal or high-value credentials in a separate
                Guarded vault.
              </div>
            </div>
          </div>

          <div className="keeper-event-section">
            <strong style={{ fontSize: 12.5 }}>What Autonomous Mode permits &amp; enforces</strong>
            <ul style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 5, fontSize: 12.5 }}>
              <li>
                Tier 1 (<code>http_request</code>, <code>proxy_run</code>, <code>ssh_exec</code>)
                and Tier 2 (<code>run_command</code> with non-interpreter CLIs) requests targeting{" "}
                <strong>{vault.name}</strong> auto-approve with zero interactive pop-ups and record
                an amber <strong>Autonomous</strong> audit trail badge.
              </li>
              <li>
                Personal/Guarded vaults remain strictly human-gated; any request mixing this vault
                with a Guarded vault fails closed to a full Decision Card.
              </li>
              <li>
                <strong>Zero-knowledge isolation</strong>, stdout/stderr redaction,{" "}
                <code>agent:deny</code>, <code>keeper.origins</code> restrictions, and Tier 2
                shell/interpreter/LOLBin blocks remain strictly enforced.
              </li>
              <li>
                This vault <strong>stays unlocked across desktop lock and RDP disconnect</strong> so
                headless automation can continue (non-autonomous Guarded vaults still lock normally).
              </li>
            </ul>
          </div>

          <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
            <span className="keeper-muted">
              Vault Master Password (verified directly against the .kdbx file)
            </span>
            <input
              type="password"
              autoFocus
              className="keeper-input"
              aria-label="Vault Master Password"
              placeholder="Enter vault master password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>

          {error && (
            <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
              {error}
            </div>
          )}
        </div>

        <div className="keeper-modal-footer">
          <button type="button" className="keeper-btn" onClick={handleClose} disabled={submitting}>
            Cancel
          </button>
          <button
            type="submit"
            className="keeper-btn keeper-btn-primary"
            disabled={submitting || !password}
            onPointerUp={recordPointerUp}
            onClick={recordButtonClick}
          >
            {submitting ? "Verifying…" : "Enable Autonomous Mode"}
          </button>
        </div>
      </form>
    </div>
  );
};
