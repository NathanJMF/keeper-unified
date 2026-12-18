import React, { useEffect, useRef, useState } from "react";
import { workspaceApi } from "../api/bridge";
import type {
  ConsumerScope,
  PairConsumerResponse,
  PairedConsumer,
  TrustedUiInteraction,
  VaultSummary,
} from "../types";
import { AlertIcon, CloseIcon, CopyIcon, ShieldIcon, TrashIcon } from "./Icons";
import { formatTableTime } from "./VaultsView";

export interface PairedConsumersPanelProps {
  consumers: PairedConsumer[];
  vaults: VaultSummary[];
  onPairConsumer: (
    vaultId: string,
    password: string,
    consumerId: string,
    allowedExePath: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<PairConsumerResponse>;
  onRevokeConsumer: (
    consumerId: string,
    interaction?: TrustedUiInteraction,
  ) => Promise<boolean | void>;
  onPickExeFile?: () => Promise<string | null>;
}

function renderConsumerScopeBadge(scope?: ConsumerScope, consumerId?: string): React.ReactNode {
  const testId = consumerId ? `consumer-scope-${consumerId}` : undefined;
  if (scope === "autonomous_only") {
    return (
      <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-start", gap: 3 }}>
        <span
          className="keeper-badge autonomous"
          data-testid={testId}
          title="Auto-paired by an agent. Restricted to autonomous sandbox vaults only; cannot access standard or locked vaults."
        >
          Autonomous Only
        </span>
        <span className="keeper-muted" style={{ fontSize: 11, lineHeight: 1.3 }}>
          Auto-paired · autonomous sandbox vaults only
        </span>
      </div>
    );
  }
  return (
    <span
      className="keeper-badge accent"
      data-testid={testId}
      title="Owner-paired with master password verification. Can redeem approved Tier 3 references from any unlocked vault."
    >
      All Vaults
    </span>
  );
}

export const PairedConsumersPanel: React.FC<PairedConsumersPanelProps> = ({
  consumers,
  vaults,
  onPairConsumer,
  onRevokeConsumer,
  onPickExeFile,
}) => {
  const [modalOpen, setModalOpen] = useState(false);
  const [selectedVaultId, setSelectedVaultId] = useState<string>("");
  const [password, setPassword] = useState("");
  const [consumerId, setConsumerId] = useState("");
  const [allowedExePath, setAllowedExePath] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [pairedSecret, setPairedSecret] = useState<PairConsumerResponse | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);
  const [copyError, setCopyError] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);

  const panelOpenedAtRef = useRef<number>(performance.now());
  const modalOpenedAtRef = useRef<number>(performance.now());
  const pairPointerProofRef = useRef<{ isTrusted: boolean; pointerType: string; ts: number } | null>(
    null,
  );
  const revokePointerProofRef = useRef<{
    isTrusted: boolean;
    pointerType: string;
    ts: number;
  } | null>(null);

  useEffect(() => {
    panelOpenedAtRef.current = performance.now();
    return () => {
      setPassword("");
      setPairedSecret(null);
    };
  }, []);

  const defaultVaultId =
    (vaults.find((v) => !v.locked) ?? vaults[0])?.id ?? "";

  const openPairModal = () => {
    modalOpenedAtRef.current = performance.now();
    pairPointerProofRef.current = null;
    setSelectedVaultId(defaultVaultId);
    setPassword("");
    setConsumerId("");
    setAllowedExePath("");
    setFormError(null);
    setPairedSecret(null);
    setCopiedSecret(false);
    setCopyError(null);
    setModalOpen(true);
  };

  const closePairModal = () => {
    pairPointerProofRef.current = null;
    setModalOpen(false);
    setPassword("");
    setConsumerId("");
    setAllowedExePath("");
    setFormError(null);
    setPairedSecret(null);
    setCopiedSecret(false);
    setCopyError(null);
  };

  const recordPairPointerUp = (e: React.PointerEvent<HTMLButtonElement>) => {
    pairPointerProofRef.current = {
      isTrusted: Boolean(e.nativeEvent.isTrusted),
      pointerType: e.nativeEvent.pointerType || "mouse",
      ts: performance.now(),
    };
  };

  const recordPairButtonClick = (e: React.MouseEvent<HTMLButtonElement>) => {
    const native = e.nativeEvent as Partial<PointerEvent> & { detail?: number };
    const pt =
      typeof native.pointerType === "string" && native.pointerType
        ? native.pointerType
        : typeof native.detail === "number" && native.detail > 0
          ? "mouse"
          : "";
    if (pt) {
      pairPointerProofRef.current = {
        isTrusted: Boolean(e.nativeEvent.isTrusted),
        pointerType: pt,
        ts: performance.now(),
      };
    }
  };

  const recordRevokePointerUp = (e: React.PointerEvent<HTMLButtonElement>) => {
    revokePointerProofRef.current = {
      isTrusted: Boolean(e.nativeEvent.isTrusted),
      pointerType: e.nativeEvent.pointerType || "mouse",
      ts: performance.now(),
    };
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (submitting) return;
    const vaultId = selectedVaultId || defaultVaultId;
    if (!vaultId) {
      setFormError("Select a registered vault to authorize consumer pairing.");
      return;
    }
    if (!password) {
      setFormError("Vault master password is required.");
      return;
    }
    if (!consumerId.trim()) {
      setFormError("Consumer ID is required (e.g. fishtank).");
      return;
    }
    if (!allowedExePath.trim()) {
      setFormError("Absolute executable path is required.");
      return;
    }
    const now = performance.now();
    const recent = pairPointerProofRef.current;
    pairPointerProofRef.current = null;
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
      settle_elapsed_ms: Math.max(0, Math.round(now - modalOpenedAtRef.current)),
      is_trusted:
        Boolean(e.nativeEvent.isTrusted) && (!hasRecentPointer || recent.isTrusted),
    };

    setFormError(null);
    setSubmitting(true);
    const submittedPassword = password;
    try {
      const response = await onPairConsumer(
        vaultId,
        submittedPassword,
        consumerId.trim(),
        allowedExePath.trim(),
        interaction,
      );
      setPassword("");
      setPairedSecret(response);
      setCopiedSecret(false);
      setCopyError(null);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  };

  const handleCopySecret = async () => {
    if (!pairedSecret) return;
    setCopyError(null);
    try {
      await workspaceApi.copyProtectedSecret(pairedSecret.consumer_secret);
      setCopiedSecret(true);
    } catch (err) {
      setCopyError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleRevoke = async (id: string, e: React.MouseEvent<HTMLButtonElement>) => {
    const now = performance.now();
    const native = e.nativeEvent as Partial<PointerEvent> & { detail?: number };
    const recent = revokePointerProofRef.current;
    revokePointerProofRef.current = null;
    const hasRecentPointer = recent !== null && now - recent.ts < 800;
    const directType =
      typeof native.pointerType === "string" && native.pointerType
        ? native.pointerType
        : typeof native.detail === "number" && native.detail > 0
          ? "mouse"
          : "";
    const rawPointerType = directType || (hasRecentPointer ? recent.pointerType : "");
    const interactionType =
      rawPointerType === "mouse" || rawPointerType === "pointer"
        ? "pointer"
        : rawPointerType === "touch" || rawPointerType === "pen"
          ? rawPointerType
          : "keyboard";
    const interaction: TrustedUiInteraction = {
      interaction_type: interactionType,
      settle_elapsed_ms: Math.max(0, Math.round(now - panelOpenedAtRef.current)),
      is_trusted:
        Boolean(e.nativeEvent.isTrusted) && (!hasRecentPointer || recent.isTrusted),
    };

    setRevokingId(id);
    setPanelError(null);
    try {
      await onRevokeConsumer(id, interaction);
    } catch (err) {
      setPanelError(err instanceof Error ? err.message : String(err));
    } finally {
      setRevokingId(null);
    }
  };

  return (
    <div className="keeper-settings-card" aria-label="Paired Consumers (Tier 3 Secret Fill)">
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 12,
          flexWrap: "wrap",
        }}
      >
        <div>
          <strong>Paired Consumers (Tier 3 Secret Fill)</strong>
          <div className="keeper-muted" style={{ fontSize: 12.5, marginTop: 2 }}>
            Trusted local desktop applications pinned by executable path that can redeem single-use
            Tier 3 secret references over the owner-only consumer pipe.
          </div>
        </div>
        <button
          type="button"
          className="keeper-btn keeper-btn-primary"
          disabled={vaults.length === 0}
          title={vaults.length === 0 ? "Register a vault before pairing a consumer" : undefined}
          onClick={openPairModal}
        >
          Pair New Consumer
        </button>
      </div>

      {panelError && (
        <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
          <span>{panelError}</span>
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet"
            style={{ minHeight: 22, padding: "2px 8px" }}
            onClick={() => setPanelError(null)}
          >
            Dismiss
          </button>
        </div>
      )}

      {consumers.length === 0 ? (
        <div
          className="keeper-muted"
          style={{
            fontSize: 12.5,
            padding: "10px 0 4px",
            borderTop: "1px solid var(--keeper-line)",
            display: "flex",
            alignItems: "center",
            gap: 8,
          }}
        >
          <ShieldIcon size={15} />
          <span>No paired consumers yet.</span>
        </div>
      ) : (
        <div className="keeper-table-scroll" style={{ borderTop: "1px solid var(--keeper-line)" }}>
          <table className="keeper-table">
            <thead>
              <tr>
                <th>Consumer ID</th>
                <th>Scope</th>
                <th>Allowed Executable</th>
                <th>Created</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {consumers.map((consumer) => (
                <tr key={consumer.consumer_id} style={{ cursor: "default" }}>
                  <td style={{ fontWeight: 700 }}>{consumer.consumer_id}</td>
                  <td>{renderConsumerScopeBadge(consumer.scope, consumer.consumer_id)}</td>
                  <td style={{ wordBreak: "break-all" }}>
                    <code>{consumer.allowed_exe_path}</code>
                  </td>
                  <td className="keeper-muted">{formatTableTime(consumer.created_at)}</td>
                  <td>
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-danger"
                      style={{ minHeight: 26, padding: "2px 9px", fontSize: 12 }}
                      disabled={revokingId === consumer.consumer_id}
                      onPointerUp={recordRevokePointerUp}
                      onClick={(e) => void handleRevoke(consumer.consumer_id, e)}
                    >
                      <TrashIcon size={13} />
                      {revokingId === consumer.consumer_id ? "Revoking…" : "Revoke"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {modalOpen && (
        <div className="keeper-modal-backdrop" onClick={closePairModal}>
          {pairedSecret ? (
            <div
              className="keeper-modal"
              role="dialog"
              aria-modal="true"
              aria-label="Consumer Secret Paired"
              style={{ width: 520 }}
              onClick={(e) => e.stopPropagation()}
            >
              <div className="keeper-modal-header">
                <strong>Consumer Paired · {pairedSecret.consumer_id}</strong>
                <button
                  type="button"
                  className="keeper-btn keeper-btn-quiet"
                  aria-label="Close paired secret dialog"
                  onClick={closePairModal}
                >
                  <CloseIcon size={15} />
                </button>
              </div>
              <div className="keeper-modal-body">
                <div className="keeper-autonomous-banner" role="alert">
                  <AlertIcon size={18} />
                  <div>
                    <div className="keeper-autonomous-banner-title">
                      Shown once — save this secret now
                    </div>
                    <div style={{ marginTop: 3 }}>
                      Keeper stores only the SHA-256 hash of this consumer secret and cannot show it
                      again after you close this dialog.
                    </div>
                  </div>
                </div>

                <div className="keeper-facts-grid">
                  <span className="keeper-facts-label">Consumer ID</span>
                  <span style={{ fontWeight: 700 }}>{pairedSecret.consumer_id}</span>
                  <span className="keeper-facts-label">Scope</span>
                  <span>{renderConsumerScopeBadge(pairedSecret.scope)}</span>
                  <span className="keeper-facts-label">Pinned Executable</span>
                  <code style={{ wordBreak: "break-all" }}>{pairedSecret.allowed_exe_path}</code>
                </div>

                <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="keeper-muted" style={{ fontSize: 12 }}>
                    One-Time Consumer Secret
                  </span>
                  <div
                    className="keeper-secret-box"
                    data-testid="consumer-secret-value"
                  >
                    {pairedSecret.consumer_secret}
                  </div>
                  <div>
                    <button
                      type="button"
                      className="keeper-btn keeper-btn-primary"
                      onClick={() => void handleCopySecret()}
                    >
                      <CopyIcon size={14} />
                      {copiedSecret ? "Copied Secret" : "Copy Secret"}
                    </button>
                  </div>
                  {copyError && (
                    <div
                      className="keeper-notice"
                      style={{ borderColor: "var(--keeper-failure-border)" }}
                    >
                      {copyError}
                    </div>
                  )}
                </div>
              </div>
              <div className="keeper-modal-footer">
                <button
                  type="button"
                  className="keeper-btn keeper-btn-primary"
                  onClick={closePairModal}
                >
                  Done
                </button>
              </div>
            </div>
          ) : (
            <form
              className="keeper-modal"
              role="dialog"
              aria-modal="true"
              aria-label="Pair New Consumer"
              style={{ width: 520 }}
              onClick={(e) => e.stopPropagation()}
              onSubmit={handleSubmit}
            >
              <div className="keeper-modal-header">
                <strong>Pair New Consumer (Tier 3 Secret Fill)</strong>
                <button
                  type="button"
                  className="keeper-btn keeper-btn-quiet"
                  aria-label="Cancel pair consumer"
                  onClick={closePairModal}
                >
                  <CloseIcon size={15} />
                </button>
              </div>

              <div className="keeper-modal-body">
                <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                  Authorize a trusted non-interpreter desktop executable to redeem single-use Tier 3
                  secret references. Direct master password verification is required.
                </div>

                <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="keeper-muted">Authorizing Vault</span>
                  <select
                    className="keeper-select"
                    aria-label="Authorizing Vault"
                    value={selectedVaultId || defaultVaultId}
                    onChange={(e) => setSelectedVaultId(e.target.value)}
                  >
                    {vaults.map((v) => (
                      <option key={v.id} value={v.id}>
                        {v.locked ? `${v.name} (Locked)` : v.name}
                      </option>
                    ))}
                  </select>
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="keeper-muted">Vault Master Password</span>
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

                <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="keeper-muted">Consumer ID</span>
                  <input
                    type="text"
                    className="keeper-input"
                    aria-label="Consumer ID"
                    placeholder="e.g. fishtank"
                    value={consumerId}
                    onChange={(e) => setConsumerId(e.target.value)}
                  />
                </label>

                <label style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                  <span className="keeper-muted">Allowed Executable Path (absolute)</span>
                  <div style={{ display: "flex", gap: 8 }}>
                    <input
                      type="text"
                      className="keeper-input"
                      style={{ flex: 1 }}
                      aria-label="Allowed Executable Path"
                      placeholder="C:\Program Files\Fishtank\Fishtank.exe"
                      value={allowedExePath}
                      onChange={(e) => setAllowedExePath(e.target.value)}
                    />
                    {onPickExeFile && (
                      <button
                        type="button"
                        className="keeper-btn"
                        onClick={async () => {
                          const picked = await onPickExeFile();
                          if (picked) setAllowedExePath(picked);
                        }}
                      >
                        Browse...
                      </button>
                    )}
                  </div>
                </label>

                {formError && (
                  <div className="keeper-notice" style={{ borderColor: "var(--keeper-failure-border)" }}>
                    {formError}
                  </div>
                )}
              </div>

              <div className="keeper-modal-footer">
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={closePairModal}
                  disabled={submitting}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="keeper-btn keeper-btn-primary"
                  disabled={submitting || !password || !consumerId.trim() || !allowedExePath.trim()}
                  onPointerUp={recordPairPointerUp}
                  onClick={recordPairButtonClick}
                >
                  {submitting ? "Pairing…" : "Pair Consumer"}
                </button>
              </div>
            </form>
          )}
        </div>
      )}
    </div>
  );
};
