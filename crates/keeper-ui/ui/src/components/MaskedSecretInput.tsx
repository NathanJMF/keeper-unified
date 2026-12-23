import React, { useState } from "react";
import { workspaceApi } from "../api/bridge";
import { generateStrongPassword24 } from "../utils/ownerPrompt";
import { EyeIcon, EyeOffIcon, SparklesIcon } from "./Icons";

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
  onGeneratePassword,
  inputRef,
  invalid = false,
}) => {
  const [revealed, setRevealed] = useState(false);
  const [generating, setGenerating] = useState(false);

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
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div
      className={`keeper-secret-input-wrap${invalid ? " invalid" : ""}${disabled ? " disabled" : ""}`}
    >
      <input
        ref={inputRef}
        id={id}
        name={name}
        type={revealed ? "text" : "password"}
        className="keeper-secret-input-field"
        value={value}
        onChange={(e) => onChange(e.target.value)}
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
        {allowGenerate && (
          <button
            type="button"
            className="keeper-secret-action-btn"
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
          className="keeper-secret-action-btn"
          disabled={disabled}
          aria-label={revealed ? "Hide secret" : "Show secret"}
          aria-pressed={revealed}
          onClick={() => setRevealed((prev) => !prev)}
        >
          {revealed ? <EyeOffIcon size={14} /> : <EyeIcon size={14} />}
          <span>{revealed ? "Hide" : "Show"}</span>
        </button>
      </div>
    </div>
  );
};
