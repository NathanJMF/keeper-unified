import React, { useEffect, useMemo, useRef, useState } from "react";
import type {
  OwnerPromptDto,
  OwnerPromptVaultSummary,
  SubmitOwnerPromptPayload,
} from "../types";
import {
  formatPromptCountdown,
  formatTtlDuration,
  getOwnerPromptFieldSpec,
  humanizeGroupPath,
  humanizeOrigin,
  humanizeOwnerPromptError,
  normalizeCanonicalOrigin,
} from "../utils/ownerPrompt";
import {
  AlertIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ClockIcon,
  CloseIcon,
  FolderIcon,
  KeyMarkIcon,
  LockIcon,
  VaultIcon,
} from "./Icons";
import { MaskedSecretInput } from "./MaskedSecretInput";

const ENTER_SETTLE_GUARD_MS = 300;

export interface OwnerPromptModalProps {
  prompts: OwnerPromptDto[];
  vaults: OwnerPromptVaultSummary[];
  paused?: boolean;
  standalone?: boolean;
  initialError?: string | null;
  initialInvalidField?: string | null;
  onSubmit: (promptId: string, payload: SubmitOwnerPromptPayload) => Promise<void>;
  onDeny: (promptId: string, reason: string) => Promise<void>;
  onDismiss?: () => void;
  onGeneratePassword?: () => Promise<string>;
  onUnlockVault?: (vaultId: string) => void;
}

function getModalHeading(prompt: OwnerPromptDto): string {
  if (prompt.kind === "vault_credential") {
    return "Add Account to Keeper";
  }
  switch (prompt.ephemeral?.secret_kind) {
    case "password":
      return "One-Time Password";
    case "token":
      return "One-Time Token";
    case "otp":
    default:
      return "One-Time Code";
  }
}

function getEphemeralFieldLabel(prompt: OwnerPromptDto): {
  label: string;
  placeholder: string;
  autoComplete: string;
} {
  switch (prompt.ephemeral?.secret_kind) {
    case "password":
      return {
        label: "One-time password",
        placeholder: "Enter one-time password or passphrase",
        autoComplete: "off",
      };
    case "token":
      return {
        label: "One-time token",
        placeholder: "Paste temporary token or secret",
        autoComplete: "off",
      };
    case "otp":
    default:
      return {
        label: "One-time code",
        placeholder: "Enter code, backup code, or PIN",
        autoComplete: "one-time-code",
      };
  }
}

function buildInitialFieldValues(prompt: OwnerPromptDto): Record<string, string> {
  const values: Record<string, string> = {};
  if (prompt.kind !== "vault_credential" || !prompt.vault_credential) {
    return values;
  }
  for (const field of prompt.vault_credential.fields) {
    if (field === "url" && prompt.vault_credential.url) {
      values[field] = prompt.vault_credential.url;
    } else {
      values[field] = "";
    }
  }
  return values;
}

function resolveInitialVaultId(
  prompt: OwnerPromptDto,
  unlockedVaults: OwnerPromptVaultSummary[],
): string {
  if (unlockedVaults.length === 0) return "";
  const preferred = prompt.vault_credential?.preferred_vault_id;
  if (preferred && unlockedVaults.some((v) => v.id === preferred)) {
    return preferred;
  }
  return unlockedVaults[0].id;
}

function computeDeadlineMs(prompt: OwnerPromptDto): number {
  const now = Date.now();
  if (prompt.expires_at_epoch_ms > now) {
    return prompt.expires_at_epoch_ms;
  }
  if (prompt.remaining_sec > 0) {
    return now + prompt.remaining_sec * 1000;
  }
  return prompt.expires_at_epoch_ms;
}

export const OwnerPromptModal: React.FC<OwnerPromptModalProps> = ({
  prompts,
  vaults,
  paused = false,
  standalone = false,
  initialError = null,
  initialInvalidField = null,
  onSubmit,
  onDeny,
  onDismiss,
  onGeneratePassword,
  onUnlockVault,
}) => {
  const [selectedPromptId, setSelectedPromptId] = useState<string | null>(
    prompts[0]?.id ?? null,
  );

  const activeIndex = useMemo(() => {
    if (prompts.length === 0) return -1;
    const idx = selectedPromptId
      ? prompts.findIndex((p) => p.id === selectedPromptId)
      : -1;
    return idx >= 0 ? idx : 0;
  }, [prompts, selectedPromptId]);

  const prompt = activeIndex >= 0 ? prompts[activeIndex] : null;
  const promptId = prompt?.id ?? "";

  const unlockedVaults = useMemo(
    () => vaults.filter((v) => !v.locked),
    [vaults],
  );

  const [selectedVaultId, setSelectedVaultId] = useState<string>(() =>
    prompt ? resolveInitialVaultId(prompt, unlockedVaults) : "",
  );
  const [fieldValues, setFieldValues] = useState<Record<string, string>>(() =>
    prompt ? buildInitialFieldValues(prompt) : {},
  );
  const [ephemeralSecret, setEphemeralSecret] = useState("");
  const [invalidField, setInvalidField] = useState<string | null>(initialInvalidField);
  const [errorMessage, setErrorMessage] = useState<string | null>(initialError);
  const [busyAction, setBusyAction] = useState<"submit" | "deny" | null>(null);
  const [deadlineMs, setDeadlineMs] = useState<number>(() =>
    prompt ? computeDeadlineMs(prompt) : 0,
  );
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  const openedAtMsRef = useRef<number>(Date.now());
  const firstInputRef = useRef<HTMLInputElement | null>(null);
  const firstTextareaRef = useRef<HTMLTextAreaElement | null>(null);

  // Reset form state, settle timer, and focus first input whenever active prompt changes.
  useEffect(() => {
    if (!prompt) return;
    openedAtMsRef.current = Date.now();
    setFieldValues(buildInitialFieldValues(prompt));
    setEphemeralSecret("");
    setInvalidField(initialInvalidField);
    setErrorMessage(initialError);
    setBusyAction(null);
    setDeadlineMs(computeDeadlineMs(prompt));
    setNowMs(Date.now());
    setSelectedVaultId(resolveInitialVaultId(prompt, unlockedVaults));

    const focusTarget = firstInputRef.current ?? firstTextareaRef.current;
    if (focusTarget && !focusTarget.disabled) {
      focusTarget.focus();
    }
    // Intentionally keyed on promptId so background refreshes do not wipe owner typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [promptId]);

  // Keep selectedVaultId aligned if vaults unlock/lock while the modal stays open.
  useEffect(() => {
    if (!prompt || prompt.kind !== "vault_credential") return;
    if (selectedVaultId && unlockedVaults.some((v) => v.id === selectedVaultId)) {
      return;
    }
    setSelectedVaultId(resolveInitialVaultId(prompt, unlockedVaults));
  }, [prompt, selectedVaultId, unlockedVaults]);

  // Live countdown ticker.
  useEffect(() => {
    if (!prompt) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [prompt, promptId]);

  // Clear local secret state on unmount.
  useEffect(() => {
    return () => {
      setFieldValues({});
      setEphemeralSecret("");
    };
  }, []);

  // Allow Escape anywhere in standalone popup window mode to dismiss cleanly.
  useEffect(() => {
    if (!standalone || !onDismiss) return;
    const onWindowKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && busyAction === null) {
        e.preventDefault();
        onDismiss();
      }
    };
    window.addEventListener("keydown", onWindowKeyDown);
    return () => window.removeEventListener("keydown", onWindowKeyDown);
  }, [standalone, onDismiss, busyAction]);

  if (!prompt) {
    return null;
  }

  const isVaultPrompt = prompt.kind === "vault_credential";
  const vaultSpec = prompt.vault_credential;
  const ephemeralSpec = prompt.ephemeral;
  const heading = getModalHeading(prompt);
  const humanizedOrigins = prompt.allowed_origins.map(humanizeOrigin);
  const remainingSec = Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
  const isExpired = remainingSec <= 0;
  const countdownText = formatPromptCountdown(remainingSec);
  const noUnlockedVaults = isVaultPrompt && unlockedVaults.length === 0;
  const isBusy = busyAction !== null;

  const submitDisabled = isBusy || isExpired || paused || noUnlockedVaults;

  const handleFormKeyDown = (e: React.KeyboardEvent<HTMLFormElement>) => {
    if (e.key === "Escape" && onDismiss && !isBusy) {
      e.preventDefault();
      e.stopPropagation();
      onDismiss();
      return;
    }
    if (e.key === "Enter") {
      const targetTag = (e.target as HTMLElement | null)?.tagName?.toUpperCase() ?? "";
      if (targetTag === "TEXTAREA") return;
      if (Date.now() - openedAtMsRef.current < ENTER_SETTLE_GUARD_MS) {
        e.preventDefault();
        e.stopPropagation();
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (isBusy) return;

    if (paused) {
      setErrorMessage("Agent access is currently paused. Resume access to continue.");
      return;
    }
    if (isExpired) {
      setErrorMessage("This request has expired.");
      return;
    }

    setErrorMessage(null);
    setInvalidField(null);

    let payload: SubmitOwnerPromptPayload;
    if (isVaultPrompt && vaultSpec) {
      if (!selectedVaultId) {
        setErrorMessage("Unlock a Keeper vault before saving this account.");
        return;
      }
      const submittedValues: Record<string, string> = {};
      for (const fieldName of vaultSpec.fields) {
        const spec = getOwnerPromptFieldSpec(fieldName);
        const rawValue = fieldValues[fieldName] ?? "";
        const checkVal = spec.masked ? rawValue : rawValue.trim();
        if (spec.required && checkVal.length === 0) {
          setInvalidField(fieldName);
          setErrorMessage(`Enter a value for ${spec.label} before saving.`);
          return;
        }
        if (fieldName === "url" && checkVal.length > 0) {
          const normalized = normalizeCanonicalOrigin(checkVal);
          if (!normalized) {
            setInvalidField("url");
            setErrorMessage("Enter a valid website URL (for example, https://example.com).");
            return;
          }
          if (prompt.allowed_origins.length > 0) {
            const allowedCanonical = new Set(
              prompt.allowed_origins
                .map(normalizeCanonicalOrigin)
                .filter((x): x is string => Boolean(x)),
            );
            if (allowedCanonical.size > 0 && !allowedCanonical.has(normalized)) {
              setInvalidField("url");
              setErrorMessage(
                "Website URL must stay within the locked origin shown above.",
              );
              return;
            }
          }
        }
        if (checkVal.length > 0) {
          submittedValues[fieldName] = spec.masked ? rawValue : checkVal;
        }
      }
      payload = {
        vault_id: selectedVaultId,
        values: submittedValues,
      };
    } else {
      const secretVal = ephemeralSecret;
      if (secretVal.trim().length === 0) {
        setInvalidField("ephemeral_secret");
        const fieldInfo = getEphemeralFieldLabel(prompt);
        setErrorMessage(`Enter the ${fieldInfo.label.toLowerCase()} before sending.`);
        return;
      }
      payload = {
        secret: secretVal,
      };
    }

    setBusyAction("submit");
    try {
      await onSubmit(prompt.id, payload);
      setFieldValues({});
      setEphemeralSecret("");
    } catch (err) {
      setErrorMessage(humanizeOwnerPromptError(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleDeny = async () => {
    if (isBusy) return;
    setErrorMessage(null);
    setBusyAction("deny");
    try {
      await onDeny(prompt.id, "Declined by owner");
      setFieldValues({});
      setEphemeralSecret("");
    } catch (err) {
      setErrorMessage(humanizeOwnerPromptError(err));
    } finally {
      setBusyAction(null);
    }
  };

  const ephemeralFieldInfo = getEphemeralFieldLabel(prompt);
  const selectedVaultObj = unlockedVaults.find((v) => v.id === selectedVaultId) ?? null;

  const dialogContent = (
    <form
      className={`keeper-modal keeper-owner-modal${standalone ? " keeper-owner-modal-standalone" : ""}`}
      role="dialog"
      aria-modal="true"
      aria-label={heading}
      onClick={(e) => e.stopPropagation()}
      onKeyDown={handleFormKeyDown}
      onSubmit={(e) => void handleSubmit(e)}
      noValidate
    >
      <div className="keeper-modal-header">
        <div className="keeper-owner-header-left">
          <div className="keeper-section-icon keeper-owner-icon">
            {isVaultPrompt ? <VaultIcon size={17} /> : <KeyMarkIcon size={17} />}
          </div>
          <strong className="keeper-owner-heading">{heading}</strong>
        </div>

        <div className="keeper-owner-header-right">
          {prompts.length > 1 && (
            <div className="keeper-owner-pager" aria-label="Pending requests">
              <button
                type="button"
                className="keeper-owner-pager-btn"
                aria-label="Previous prompt"
                disabled={isBusy}
                onClick={() => {
                  const prevIdx = (activeIndex - 1 + prompts.length) % prompts.length;
                  setSelectedPromptId(prompts[prevIdx].id);
                }}
              >
                <ChevronLeftIcon size={13} />
              </button>
              <span className="keeper-owner-pager-count">
                {activeIndex + 1} of {prompts.length}
              </span>
              <button
                type="button"
                className="keeper-owner-pager-btn"
                aria-label="Next prompt"
                disabled={isBusy}
                onClick={() => {
                  const nextIdx = (activeIndex + 1) % prompts.length;
                  setSelectedPromptId(prompts[nextIdx].id);
                }}
              >
                <ChevronRightIcon size={13} />
              </button>
            </div>
          )}
          {onDismiss && (
            <button
              type="button"
              className="keeper-btn keeper-btn-quiet keeper-owner-close-btn"
              aria-label={standalone ? "Close prompt" : "Minimize prompt"}
              disabled={isBusy}
              onClick={onDismiss}
            >
              <CloseIcon size={15} />
            </button>
          )}
        </div>
      </div>

        <div className="keeper-modal-body keeper-owner-body">
          <div className="keeper-owner-intro">
            <div className="keeper-owner-attribution">
              Requested by <span>{prompt.caller_label}</span>
            </div>
            <h2 className="keeper-owner-title">{prompt.title}</h2>
            <p className="keeper-owner-reason">{prompt.reason}</p>
          </div>

          {!isVaultPrompt && ephemeralSpec && (
            <div className="keeper-owner-ephemeral-strip">
              <span className="keeper-owner-ephemeral-meta">
                <ClockIcon size={13} />
                <span>
                  Never saved · Single-use · Discarded{" "}
                  {formatTtlDuration(ephemeralSpec.ttl_sec)} after sending
                </span>
              </span>
              <span
                className={`keeper-owner-countdown${
                  isExpired
                    ? " is-expired"
                    : remainingSec <= 30
                      ? " is-expiring"
                      : ""
                }`}
              >
                {isExpired ? "Expired" : `Respond within ${countdownText}`}
              </span>
            </div>
          )}

          <div className="keeper-owner-scope">
            <div className="keeper-owner-scope-row">
              <span className="keeper-owner-scope-label">
                {humanizedOrigins.length > 1 ? "Locked origins" : "Locked origin"}
              </span>
              <div className="keeper-owner-origin-list">
                {humanizedOrigins.map((origin) => (
                  <span
                    key={origin.raw}
                    className="keeper-origin-chip"
                    title={origin.raw}
                  >
                    <LockIcon size={12} className="keeper-origin-lock" />
                    <span className="keeper-origin-host">
                      {origin.schemePrefix && (
                        <span className="keeper-origin-subtle">{origin.schemePrefix}</span>
                      )}
                      {origin.subdomainPrefix && (
                        <span className="keeper-origin-subtle">{origin.subdomainPrefix}</span>
                      )}
                      <strong className="keeper-origin-domain">
                        {origin.registrableDomain}
                      </strong>
                      {origin.portSuffix && (
                        <span className="keeper-origin-subtle">{origin.portSuffix}</span>
                      )}
                    </span>
                  </span>
                ))}
              </div>
            </div>

            {isVaultPrompt && vaultSpec && (
              <div className="keeper-owner-scope-row">
                <span className="keeper-owner-scope-label">Keeper folder</span>
                <span className="keeper-folder-chip">
                  <FolderIcon size={13} />
                  <span>{humanizeGroupPath(vaultSpec.group_path)}</span>
                </span>
              </div>
            )}

            {!isVaultPrompt && ephemeralSpec?.consumer_id && (
              <div className="keeper-owner-scope-row">
                <span className="keeper-owner-scope-label">Target app</span>
                <span className="keeper-owner-consumer-text">
                  For <strong>{ephemeralSpec.consumer_id}</strong>
                  {ephemeralSpec.consumer_id.toLowerCase() === "fish"
                    ? " · Browser automation"
                    : ""}
                </span>
              </div>
            )}
          </div>

          {paused && (
            <div className="keeper-owner-locked" role="status">
              <AlertIcon size={16} />
              <div>
                <strong>Agent access is paused</strong>
                <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                  Resume agent access in Keeper before submitting this request.
                </div>
              </div>
            </div>
          )}

          {noUnlockedVaults && (
            <div className="keeper-owner-locked" role="status">
              <LockIcon size={16} />
              <div style={{ flex: 1 }}>
                <strong>Vault Locked</strong>
                <div className="keeper-muted" style={{ fontSize: 12.5 }}>
                  Unlock a KeePass vault in Keeper to save this account securely.
                </div>
              </div>
              {onUnlockVault && vaults[0] && (
                <button
                  type="button"
                  className="keeper-btn"
                  onClick={() => onUnlockVault(vaults[0].id)}
                >
                  Unlock Vault
                </button>
              )}
            </div>
          )}

          {isVaultPrompt && vaultSpec && (
            <div className="keeper-owner-fields">
              {unlockedVaults.length > 1 && (
                <label className="keeper-owner-field">
                  <span className="keeper-owner-field-label">Target Vault</span>
                  <select
                    className="keeper-select"
                    aria-label="Target Vault"
                    value={selectedVaultId}
                    disabled={isBusy}
                    onChange={(e) => setSelectedVaultId(e.target.value)}
                  >
                    {unlockedVaults.map((v) => (
                      <option key={v.id} value={v.id}>
                        {v.name}
                      </option>
                    ))}
                  </select>
                </label>
              )}

              {unlockedVaults.length === 1 && selectedVaultObj && (
                <div className="keeper-owner-vault-caption">
                  Saving to <strong>{selectedVaultObj.name}</strong>
                </div>
              )}

              {vaultSpec.fields.map((fieldName, idx) => {
                const spec = getOwnerPromptFieldSpec(fieldName);
                const inputId = `owner-prompt-field-${fieldName}`;
                const fieldVal = fieldValues[fieldName] ?? "";
                const isFirst = idx === 0;
                const isInvalid = invalidField === fieldName;

                return (
                  <div key={fieldName} className="keeper-owner-field">
                    <label htmlFor={inputId} className="keeper-owner-field-label">
                      {spec.label}
                      {!spec.required && (
                        <span className="keeper-muted" style={{ fontWeight: 500 }}>
                          {" "}
                          (optional)
                        </span>
                      )}
                    </label>

                    {spec.masked ? (
                      <MaskedSecretInput
                        id={inputId}
                        name={fieldName}
                        inputRef={isFirst ? firstInputRef : undefined}
                        value={fieldVal}
                        onChange={(nextVal) => {
                          setFieldValues((prev) => ({ ...prev, [fieldName]: nextVal }));
                          if (invalidField === fieldName) setInvalidField(null);
                        }}
                        placeholder={spec.placeholder}
                        ariaLabel={spec.label}
                        autoComplete={spec.autoComplete}
                        disabled={isBusy || noUnlockedVaults}
                        allowGenerate={spec.allowGenerate}
                        onGeneratePassword={onGeneratePassword}
                        invalid={isInvalid}
                      />
                    ) : spec.multiline ? (
                      <textarea
                        ref={isFirst ? firstTextareaRef : undefined}
                        id={inputId}
                        name={fieldName}
                        rows={3}
                        className={`keeper-input keeper-owner-textarea${isInvalid ? " invalid" : ""}`}
                        value={fieldVal}
                        onChange={(e) => {
                          setFieldValues((prev) => ({ ...prev, [fieldName]: e.target.value }));
                          if (invalidField === fieldName) setInvalidField(null);
                        }}
                        placeholder={spec.placeholder}
                        disabled={isBusy || noUnlockedVaults}
                      />
                    ) : (
                      <input
                        ref={isFirst ? firstInputRef : undefined}
                        id={inputId}
                        name={fieldName}
                        type={spec.inputType}
                        className={`keeper-input${isInvalid ? " invalid" : ""}`}
                        value={fieldVal}
                        onChange={(e) => {
                          setFieldValues((prev) => ({ ...prev, [fieldName]: e.target.value }));
                          if (invalidField === fieldName) setInvalidField(null);
                        }}
                        placeholder={spec.placeholder}
                        autoComplete={spec.autoComplete}
                        disabled={isBusy || noUnlockedVaults}
                        aria-invalid={isInvalid || undefined}
                      />
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {!isVaultPrompt && ephemeralSpec && (
            <div className="keeper-owner-fields">
              <div className="keeper-owner-field">
                <label htmlFor="owner-prompt-ephemeral-input" className="keeper-owner-field-label">
                  {ephemeralFieldInfo.label}
                </label>
                <MaskedSecretInput
                  id="owner-prompt-ephemeral-input"
                  name="secret"
                  inputRef={firstInputRef}
                  value={ephemeralSecret}
                  onChange={(nextVal) => {
                    setEphemeralSecret(nextVal);
                    if (invalidField === "ephemeral_secret") setInvalidField(null);
                  }}
                  placeholder={ephemeralFieldInfo.placeholder}
                  ariaLabel={ephemeralFieldInfo.label}
                  autoComplete={ephemeralFieldInfo.autoComplete}
                  disabled={isBusy || isExpired}
                  invalid={invalidField === "ephemeral_secret"}
                />
                {ephemeralSpec.secret_kind === "otp" && (
                  <p className="keeper-owner-otp-hint">
                    If this is a 30s authenticator code, wait for a fresh code before submitting.
                  </p>
                )}
              </div>
            </div>
          )}

          {errorMessage && (
            <div className="keeper-owner-error" role="alert">
              <AlertIcon size={15} />
              <span>{errorMessage}</span>
            </div>
          )}

          <details className="keeper-event-section keeper-owner-tech">
            <summary className="keeper-owner-tech-summary">Technical details</summary>
            <div className="keeper-facts-grid keeper-owner-tech-grid">
              <span className="keeper-facts-label">Prompt ID</span>
              <span className="keeper-owner-tech-value">{prompt.id}</span>

              <span className="keeper-facts-label">Request Type</span>
              <span className="keeper-owner-tech-value">{prompt.kind}</span>

              <span className="keeper-facts-label">Allowed Origins</span>
              <span className="keeper-owner-tech-value">
                {prompt.allowed_origins.join(", ")}
              </span>

              {isVaultPrompt && vaultSpec && (
                <>
                  <span className="keeper-facts-label">Folder Path</span>
                  <span className="keeper-owner-tech-value">{vaultSpec.group_path}</span>

                  <span className="keeper-facts-label">Fields</span>
                  <span className="keeper-owner-tech-value">
                    {vaultSpec.fields.join(", ")}
                  </span>

                  <span className="keeper-facts-label">Vault ID</span>
                  <span className="keeper-owner-tech-value">
                    {selectedVaultId || "None unlocked"}
                  </span>

                  {vaultSpec.url && (
                    <>
                      <span className="keeper-facts-label">Prefill URL</span>
                      <span className="keeper-owner-tech-value">{vaultSpec.url}</span>
                    </>
                  )}
                </>
              )}

              {!isVaultPrompt && ephemeralSpec && (
                <>
                  <span className="keeper-facts-label">Secret Kind</span>
                  <span className="keeper-owner-tech-value">{ephemeralSpec.secret_kind}</span>

                  <span className="keeper-facts-label">Single-Use TTL</span>
                  <span className="keeper-owner-tech-value">{ephemeralSpec.ttl_sec}s</span>

                  <span className="keeper-facts-label">Consumer</span>
                  <span className="keeper-owner-tech-value">
                    {ephemeralSpec.consumer_id ?? "Any Tier-1 tool"}
                  </span>
                </>
              )}
            </div>
          </details>
        </div>

        <div className="keeper-modal-footer keeper-owner-footer">
          <button
            type="button"
            className="keeper-btn keeper-btn-quiet keeper-owner-deny-btn"
            disabled={isBusy}
            onClick={() => void handleDeny()}
          >
            {busyAction === "deny" ? "Denying…" : "Deny"}
          </button>
          <button
            type="submit"
            className="keeper-btn keeper-btn-primary"
            disabled={submitDisabled}
          >
            {busyAction === "submit"
              ? isVaultPrompt
                ? "Saving…"
                : "Sending…"
              : isVaultPrompt
                ? "Save to Keeper"
                : "Send Once"}
          </button>
        </div>
      </form>
  );

  if (standalone) {
    return dialogContent;
  }

  return (
    <div
      className="keeper-modal-backdrop"
      onClick={onDismiss && !isBusy ? onDismiss : undefined}
    >
      {dialogContent}
    </div>
  );
};
