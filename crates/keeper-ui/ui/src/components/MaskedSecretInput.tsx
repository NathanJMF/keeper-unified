import React, { useRef, useState } from "react";
import { workspaceApi } from "../api/bridge";
import { generateStrongPassword24 } from "../utils/ownerPrompt";
import { ClipboardIcon, EyeIcon, EyeOffIcon, SparklesIcon } from "./Icons";

export interface MaskedSecretInputProps {
  id?: string;
  name?: string;
  value: string;
  onChange: (nextValue: string) => void;
  placeholder?: string;
  ariaLabel?: string;
  autoComplete?: string;
  disabled?: boolean;
  allowGenerate?: boolean;
  allowPaste?: boolean;
  onGeneratePassword?: () => Promise<string>;
  inputRef?: React.Ref<HTMLInputElement>;
  invalid?: boolean;
}

export const MaskedSecretInput: React.FC<MaskedSecretInputProps> = ({
  id,
  name,
  value,
  onChange,
  placeholder,
  ariaLabel,
  autoComplete = "off",
  disabled = false,
  allowGenerate = false,
  allowPaste = true,
  onGeneratePassword,
  inputRef,
  invalid = false,
}) => {
  const [revealed, setRevealed] = useState(false);
  const [generating, setGenerating] = useState(false);
  const [pasteNotice, setPasteNotice] = useState<string | null>(null);
  const localInputRef = useRef<HTMLInputElement | null>(null);

  const assignRef = (node: HTMLInputElement | null) => {
    localInputRef.current = node;
    if (typeof inputRef === "function") {
      inputRef(node);
    } else if (inputRef && typeof inputRef === "object") {
      (inputRef as React.MutableRefObject<HTMLInputElement | null>).current = node;
    }
  };

  const handleGenerate = async () => {
    if (disabled || generating) return;
    setGenerating(true);
    try {
      let generated = "";
      try {
        generated = onGeneratePassword
          ? await onGeneratePassword()
          : await workspaceApi.generateOwnerPassword();
      } catch {
        generated = "";
      }
      if (!generated) {
        generated = generateStrongPassword24();
      }
      onChange(generated);
      setRevealed(true);
      setPasteNotice(null);
    } finally {
      setGenerating(false);
    }
  };

  const handlePaste = async () => {
    if (disabled) return;
    try {
      if (!navigator.clipboard || typeof navigator.clipboard.readText !== "function") {
        setPasteNotice("Clipboard unavailable");
        localInputRef.current?.focus();
        return;
      }
      const text = await navigator.clipboard.readText();
      if (text && text.length > 0) {
        onChange(text.trim());
        setPasteNotice(null);
      } else {
        setPasteNotice("Clipboard empty");
      }
      localInputRef.current?.focus();
    } catch {
      setPasteNotice("Use Ctrl+V to paste");
      localInputRef.current?.focus();
    }
  };

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
      <div
        className={`keeper-secret-input-shell keeper-secret-input-wrap${invalid ? " invalid" : ""}${disabled ? " disabled" : ""}`}
      >
        <input
          ref={assignRef}
          id={id}
          name={name}
          type={revealed ? "text" : "password"}
          className="keeper-secret-input-field"
          value={value}
          onChange={(e) => {
            setPasteNotice(null);
            onChange(e.target.value);
          }}
          placeholder={placeholder}
          aria-label={ariaLabel}
          aria-invalid={invalid || undefined}
          autoComplete={autoComplete}
          spellCheck={false}
          autoCapitalize="off"
          autoCorrect="off"
          disabled={disabled}
        />
        <div className="keeper-secret-input-actions">
          {allowPaste && (
            <button
              type="button"
              className="keeper-secret-inline-btn paste-btn"
              disabled={disabled}
              aria-label="Paste from clipboard"
              title="Paste from clipboard"
              onClick={() => void handlePaste()}
            >
              <ClipboardIcon size={13} />
              <span>Paste</span>
            </button>
          )}
          {allowGenerate && (
            <button
              type="button"
              className="keeper-secret-inline-btn"
              disabled={disabled || generating}
              onClick={() => void handleGenerate()}
              title="Generate a strong 24-character password"
            >
              <SparklesIcon size={13} />
              <span>{generating ? "Generating…" : "Generate"}</span>
            </button>
          )}
          <button
            type="button"
            className="keeper-secret-inline-btn"
            disabled={disabled}
            aria-label={revealed ? "Hide secret" : "Show secret"}
            aria-pressed={revealed}
            title={revealed ? "Hide secret" : "Show secret"}
            onClick={() => setRevealed((prev) => !prev)}
          >
            {revealed ? <EyeOffIcon size={14} /> : <EyeIcon size={14} />}
          </button>
        </div>
      </div>
      {pasteNotice && (
        <span className="keeper-muted" style={{ fontSize: 11 }} role="status">
          {pasteNotice}
        </span>
      )}
    </div>
  );
};
