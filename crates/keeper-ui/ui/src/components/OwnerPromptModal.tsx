import React, { useEffect, useMemo, useRef, useState } from "react";
import { workspaceApi } from "../api/bridge";
import type {
  OwnerPromptDto,
  OwnerPromptVaultSummary,
  RemotePromptSourceDto,
  SubmitOwnerPromptPayload,
  SubmitRemoteOwnerPromptPayload,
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
  CheckIcon,
  ChevronDownIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  ClockIcon,
  CloseIcon,
  FolderIcon,
  GlobeRemoteIcon,
  KeyMarkIcon,
  LockIcon,
  ShieldCheckIcon,
} from "./Icons";
import { MaskedSecretInput } from "./MaskedSecretInput";

export const ENTER_SETTLE_GUARD_MS = 300;
export const REMOTE_KEYBOARD_SETTLE_GUARD_MS = 750;

export interface OwnerPromptModalProps {
  prompts: OwnerPromptDto[];
  vaults: OwnerPromptVaultSummary[];
  paused?: boolean;
  standalone?: boolean;
  initialError?: string | null;
  initialInvalidField?: string | null;
  onSubmit: (promptId: string, payload: SubmitOwnerPromptPayload) => Promise<void>;
  onSubmitRemote?: (
    promptId: string,
    payload: SubmitRemoteOwnerPromptPayload,
  ) => Promise<void>;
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
        placeholder: "Code, PIN, password, or token...",
        autoComplete: "one-time-code",
      };
  }
}

function formatTransportLabel(transport: RemotePromptSourceDto["transport"]): string {
  if (transport === "tailscale") return "Tailscale";
  if (transport === "loopback") return "Loopback";
  return "LAN";
}

function formatConsumerLabel(consumerId: string): string {
  const trimmed = consumerId.trim();
  if (!trimmed) return trimmed;
  return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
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

export const RemoteSourceBanner: React.FC<{ source: RemotePromptSourceDto }> = ({ source }) => {
  const reportedHost = source.reported_host?.trim() ?? "";
  const reportedAgent = source.reported_agent?.trim() ?? "";
  const sameHost =
    Boolean(reportedHost) &&
    reportedHost.toLowerCase() === source.pairing_label.trim().toLowerCase();

  let secondaryText: string | null = null;
  if (sameHost) {
    if (reportedAgent) {
      secondaryText = `Agent: ${reportedAgent}`;
    }
  } else if (reportedHost || reportedAgent) {
    secondaryText = `Reported by VM: ${[reportedHost, reportedAgent].filter(Boolean).join(" · ")}`;
  }

  return (
    <div className="keeper-remote-badge" role="status" aria-label="Remote request source">
      <div className="keeper-remote-badge-primary">
        <GlobeRemoteIcon size={13} />
        <span>
          Remote · {formatTransportLabel(source.transport)} · {source.pairing_label}
        </span>
        <span className="keeper-quiet-tag">{source.peer_ip}</span>
      </div>
      {secondaryText && <div className="keeper-remote-badge-secondary">{secondaryText}</div>}
    </div>
  );
};

export const OwnerPromptModal: React.FC<OwnerPromptModalProps> = ({
  prompts,
  vaults,
  paused = false,
  standalone = false,
  initialError = null,
  initialInvalidField = null,
  onSubmit,
  onSubmitRemote,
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
  const isRemoteReturn = Boolean(prompt?.remote_return_mode);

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
  const [remoteKeyboardSettled, setRemoteKeyboardSettled] = useState<boolean>(!isRemoteReturn);

  const openedAtMsRef = useRef<number>(Date.now());
  const firstInputRef = useRef<HTMLInputElement | null>(null);
  const firstTextareaRef = useRef<HTMLTextAreaElement | null>(null);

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

    const remoteMode = Boolean(prompt.remote_return_mode);
    setRemoteKeyboardSettled(!remoteMode);

    let settleTimer: number | undefined;
    if (remoteMode) {
      settleTimer = window.setTimeout(() => {
        setRemoteKeyboardSettled(true);
      }, REMOTE_KEYBOARD_SETTLE_GUARD_MS);
    }

    const focusTarget = firstInputRef.current ?? firstTextareaRef.current;
    if (focusTarget && !focusTarget.disabled) {
      focusTarget.focus();
    }
    return () => {
      if (settleTimer !== undefined) {
        window.clearTimeout(settleTimer);
      }
    };
    // Intentionally keyed on promptId so background refreshes do not wipe owner typing.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [promptId]);

  useEffect(() => {
    if (!prompt || prompt.kind !== "vault_credential" || prompt.remote_return_mode) return;
    if (selectedVaultId && unlockedVaults.some((v) => v.id === selectedVaultId)) {
      return;
    }
    setSelectedVaultId(resolveInitialVaultId(prompt, unlockedVaults));
  }, [prompt, selectedVaultId, unlockedVaults]);

  useEffect(() => {
    if (!prompt) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [prompt, promptId]);

  useEffect(() => {
    return () => {
      setFieldValues({});
      setEphemeralSecret("");
    };
  }, []);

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
  const remoteSource = prompt.remote_source ?? null;
  const heading = getModalHeading(prompt);
  const humanizedOrigins = prompt.allowed_origins.map(humanizeOrigin);
  const remainingSec = Math.max(0, Math.ceil((deadlineMs - nowMs) / 1000));
  const isExpired = remainingSec <= 0;
  const countdownText = formatPromptCountdown(remainingSec);
  const noUnlockedVaults = isVaultPrompt && !isRemoteReturn && unlockedVaults.length === 0;
  const effectivePaused = !isRemoteReturn && paused;
  const isBusy = busyAction !== null;

  const submitDisabled = isBusy || isExpired || effectivePaused || noUnlockedVaults;

  const handleFormKeyDown = (e: React.KeyboardEvent<HTMLFormElement>) => {
    if (e.key === "Escape" && onDismiss && !isBusy) {
      e.preventDefault();
      e.stopPropagation();
      onDismiss();
      return;
    }

    const elapsed = Date.now() - openedAtMsRef.current;

    // 750ms keyboard settle guard for remote popups prevents accidental typing into stolen focus.
    if (isRemoteReturn && elapsed < REMOTE_KEYBOARD_SETTLE_GUARD_MS) {
      if (e.key !== "Tab" && e.key !== "Shift" && e.key !== "Control" && e.key !== "Alt" && e.key !== "Meta") {
        e.preventDefault();
        e.stopPropagation();
        return;
      }
    }

    if (e.key === "Enter") {
      const targetTag = (e.target as HTMLElement | null)?.tagName?.toUpperCase() ?? "";
      if (targetTag === "TEXTAREA") return;
      const guardMs = isRemoteReturn ? REMOTE_KEYBOARD_SETTLE_GUARD_MS : ENTER_SETTLE_GUARD_MS;
      if (elapsed < guardMs) {
        e.preventDefault();
        e.stopPropagation();
      }
    }
  };

  const handleSubmit = async (e: React.FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    if (isBusy) return;

    if (effectivePaused) {
      setErrorMessage("Agent access is currently paused. Resume access to continue.");
      return;
    }
    if (isExpired) {
      setErrorMessage("This request has expired.");
      return;
    }

    setErrorMessage(null);
    setInvalidField(null);

    if (isVaultPrompt && vaultSpec) {
      if (!isRemoteReturn && !selectedVaultId) {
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
              setErrorMessage("Website URL must stay within the locked origin shown above.");
              return;
            }
          }
        }
        if (checkVal.length > 0) {
          submittedValues[fieldName] = spec.masked ? rawValue : checkVal;
        }
      }

      setBusyAction("submit");
      try {
        if (isRemoteReturn) {
          const remotePayload: SubmitRemoteOwnerPromptPayload = { values: submittedValues };
          if (onSubmitRemote) {
            await onSubmitRemote(prompt.id, remotePayload);
          } else {
            await workspaceApi.submitRemoteOwnerPrompt(prompt.id, remotePayload);
          }
        } else {
          await onSubmit(prompt.id, {
            vault_id: selectedVaultId,
            values: submittedValues,
          });
        }
        setFieldValues({});
        setEphemeralSecret("");
      } catch (err) {
        setErrorMessage(humanizeOwnerPromptError(err));
      } finally {
        setBusyAction(null);
      }
      return;
    }

    const secretVal = ephemeralSecret;
    if (secretVal.trim().length === 0) {
      setInvalidField("ephemeral_secret");
      const fieldInfo = getEphemeralFieldLabel(prompt);
      setErrorMessage(`Enter the ${fieldInfo.label.toLowerCase()} before sending.`);
      return;
    }

    setBusyAction("submit");
    try {
      if (isRemoteReturn) {
        const remotePayload: SubmitRemoteOwnerPromptPayload = { secret: secretVal };
        if (onSubmitRemote) {
          await onSubmitRemote(prompt.id, remotePayload);
        } else {
          await workspaceApi.submitRemoteOwnerPrompt(prompt.id, remotePayload);
        }
      } else {
        await onSubmit(prompt.id, { secret: secretVal });
      }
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
      <div className="keeper-modal-head">
        <div className="keeper-modal-head-left">
          <div className="keeper-modal-icon-badge">
            <KeyMarkIcon size={19} />
          </div>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div className="keeper-modal-kicker">
              <span>{heading}</span>
              <span className="keeper-modal-caller">
                · Requested by <span>{prompt.caller_label}</span>
              </span>
            </div>
            <h2 className="keeper-modal-title">{prompt.title}</h2>
          </div>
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
              className="keeper-btn keeper-btn-quiet keeper-btn-icon"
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
        {remoteSource && <RemoteSourceBanner source={remoteSource} />}

        <div className="keeper-reason-box">{prompt.reason}</div>

        <div className="keeper-meta-strip">
          {humanizedOrigins.map((origin) => (
            <span
              key={origin.raw}
              className="keeper-origin-chip keeper-trust-chip locked"
              title={origin.raw}
            >
              <LockIcon size={12} />
              <span>
                {origin.schemePrefix && (
                  <span className="keeper-origin-subtle">{origin.schemePrefix}</span>
                )}
                {origin.subdomainPrefix && (
                  <span className="keeper-origin-subtle">{origin.subdomainPrefix}</span>
                )}
                <strong className="keeper-origin-domain">{origin.registrableDomain}</strong>
                {origin.portSuffix && (
                  <span className="keeper-origin-subtle">{origin.portSuffix}</span>
                )}
              </span>
            </span>
          ))}

          {isVaultPrompt && vaultSpec && (
            <span className="keeper-trust-chip">
              <FolderIcon size={12} />
              <span>{humanizeGroupPath(vaultSpec.group_path)}</span>
            </span>
          )}

          {!isVaultPrompt && ephemeralSpec?.consumer_id && (
            <span className="keeper-trust-chip keeper-owner-consumer-text">
              For <strong>{formatConsumerLabel(ephemeralSpec.consumer_id)}</strong>
            </span>
          )}

          <span
            className={`keeper-trust-chip${
              isExpired ? " expired" : remainingSec <= 30 ? " expiring" : ""
            }`}
          >
            <ClockIcon size={12} />
            <span>{isExpired ? "Expired" : `Respond within ${countdownText}`}</span>
          </span>
        </div>

        {isVaultPrompt && isRemoteReturn && (
          <div className="keeper-calm-reassurance">
            <ShieldCheckIcon size={14} />
            <span>
              <strong>
                Saves directly to {remoteSource?.pairing_label ?? "remote VM"}&apos;s Keeper vault
              </strong>{" "}
              — never stored on this desktop or shared in chat.
            </span>
          </div>
        )}

        {effectivePaused && (
          <div className="keeper-owner-locked" role="status">
            <AlertIcon size={16} />
            <div>
              <strong>Agent access is paused</strong>
              <div className="keeper-muted" style={{ fontSize: 12 }}>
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
              <div className="keeper-muted" style={{ fontSize: 12 }}>
                Unlock a KeePass vault in Keeper to save this account securely.
              </div>
            </div>
            {onUnlockVault && vaults[0] && (
              <button
                type="button"
                className="keeper-btn keeper-btn-sm"
                onClick={() => onUnlockVault(vaults[0].id)}
              >
                Unlock Vault
              </button>
            )}
          </div>
        )}

        {isVaultPrompt && vaultSpec && (
          <div className="keeper-owner-fields">
            {!isRemoteReturn && unlockedVaults.length > 1 && (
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

            {!isRemoteReturn && unlockedVaults.length === 1 && selectedVaultObj && (
              <div className="keeper-muted" style={{ fontSize: 12 }}>
                Saving to <strong style={{ color: "var(--ink)" }}>{selectedVaultObj.name}</strong>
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
                      className={`keeper-input${isInvalid ? " invalid" : ""}`}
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

            <div className="keeper-calm-reassurance">
              <ShieldCheckIcon size={14} />
              <span>
                <strong>Never saved · Single-use · Discarded {formatTtlDuration(ephemeralSpec.ttl_sec)} after sending</strong>{" "}
                — never written to your vault, disk, or chat history.
              </span>
            </div>
          </div>
        )}

        {isRemoteReturn && !remoteKeyboardSettled && (
          <div className="keeper-muted" style={{ fontSize: 11.5 }} role="status">
            Keyboard input unlocks in a moment to protect against accidental keystrokes…
          </div>
        )}

        {errorMessage && (
          <div className="keeper-owner-error" role="alert">
            <AlertIcon size={15} />
            <span>{errorMessage}</span>
          </div>
        )}

        <details className="keeper-tech-disclosure">
          <summary>
            <span>Technical details</span>
            <ChevronDownIcon size={13} />
          </summary>
          <div className="keeper-tech-body">
            <span className="keeper-tech-k">Prompt ID</span>
            <span className="keeper-tech-v">{prompt.id}</span>

            <span className="keeper-tech-k">Request Type</span>
            <span className="keeper-tech-v">{prompt.kind}</span>

            <span className="keeper-tech-k">Allowed Origins</span>
            <span className="keeper-tech-v">{prompt.allowed_origins.join(", ")}</span>

            {remoteSource && (
              <>
                <span className="keeper-tech-k">Verified Pairing</span>
                <span className="keeper-tech-v">
                  {remoteSource.pairing_label} ({remoteSource.peer_ip} · {remoteSource.transport})
                </span>
                <span className="keeper-tech-k">Return Mode</span>
                <span className="keeper-tech-v">Remote zero-disk handoff</span>
              </>
            )}

            {isVaultPrompt && vaultSpec && (
              <>
                <span className="keeper-tech-k">Folder Path</span>
                <span className="keeper-tech-v">{vaultSpec.group_path}</span>

                <span className="keeper-tech-k">Fields</span>
                <span className="keeper-tech-v">{vaultSpec.fields.join(", ")}</span>

                {!isRemoteReturn && (
                  <>
                    <span className="keeper-tech-k">Vault ID</span>
                    <span className="keeper-tech-v">{selectedVaultId || "None unlocked"}</span>
                  </>
                )}

                {vaultSpec.url && (
                  <>
                    <span className="keeper-tech-k">Prefill URL</span>
                    <span className="keeper-tech-v">{vaultSpec.url}</span>
                  </>
                )}
              </>
            )}

            {!isVaultPrompt && ephemeralSpec && (
              <>
                <span className="keeper-tech-k">Secret Kind</span>
                <span className="keeper-tech-v">{ephemeralSpec.secret_kind}</span>

                <span className="keeper-tech-k">Single-Use TTL</span>
                <span className="keeper-tech-v">{ephemeralSpec.ttl_sec}s</span>

                <span className="keeper-tech-k">Consumer</span>
                <span className="keeper-tech-v">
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
          className="keeper-btn keeper-btn-deny"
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
          {isVaultPrompt ? <ShieldCheckIcon size={14} /> : <CheckIcon size={14} />}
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
