// Shared utilities for Keeper v0.4.0 Owner Prompts (origin humanization,
// Appendix A.5 field metadata, CSPRNG password fallback, and calm error mapping).

const UPPER_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER_CHARS = "abcdefghijkmnpqrstuvwxyz";
const DIGIT_CHARS = "23456789";
const SYMBOL_CHARS = "!@#$%^&*-_=+?";
const ALL_CHARS = UPPER_CHARS + LOWER_CHARS + DIGIT_CHARS + SYMBOL_CHARS;
const GENERATED_PASSWORD_LENGTH = 24;

function randomIndex(maxExclusive: number): number {
  if (maxExclusive <= 1) return 0;
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj || typeof cryptoObj.getRandomValues !== "function") {
    throw new Error("Secure random generator unavailable.");
  }
  const maxByte = 256;
  const limit = maxByte - (maxByte % maxExclusive);
  const buf = new Uint8Array(1);
  for (;;) {
    cryptoObj.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % maxExclusive;
    }
  }
}

/**
 * Generates a 24-character unambiguous strong password containing at least one
 * uppercase letter, one lowercase letter, one digit, and one symbol using WebCrypto CSPRNG.
 */
export function generateStrongPassword24(): string {
  const chars: string[] = [
    UPPER_CHARS[randomIndex(UPPER_CHARS.length)],
    LOWER_CHARS[randomIndex(LOWER_CHARS.length)],
    DIGIT_CHARS[randomIndex(DIGIT_CHARS.length)],
    SYMBOL_CHARS[randomIndex(SYMBOL_CHARS.length)],
  ];
  while (chars.length < GENERATED_PASSWORD_LENGTH) {
    chars.push(ALL_CHARS[randomIndex(ALL_CHARS.length)]);
  }
  for (let i = chars.length - 1; i > 0; i -= 1) {
    const j = randomIndex(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }
  return chars.join("");
}

const TWO_LABEL_PUBLIC_SUFFIXES = new Set([
  "co.uk",
  "org.uk",
  "ac.uk",
  "gov.uk",
  "com.au",
  "net.au",
  "org.au",
  "co.jp",
  "ne.jp",
  "or.jp",
  "co.nz",
  "com.br",
  "co.za",
  "com.sg",
  "com.hk",
  "co.kr",
  "co.in",
]);

export interface HumanizedOrigin {
  raw: string;
  schemePrefix: string;
  subdomainPrefix: string;
  registrableDomain: string;
  portSuffix: string;
  displayText: string;
  isPunycode: boolean;
}

function isIpOrSingleHost(hostname: string): boolean {
  if (!hostname.includes(".")) return true;
  if (hostname.startsWith("[") && hostname.endsWith("]")) return true;
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname);
}

/**
 * Humanizes a canonical origin for primary UI display:
 * - Strips default `:443/` for `https://` (and `:80/` for loopback `http://`, `:22` for `ssh://`).
 * - Emphasizes the registrable domain while keeping subdomain prefix subtle.
 * - Preserves IDN punycode (`xn--...`) verbatim so deceptive lookalikes stay visible.
 */
export function humanizeOrigin(raw: string): HumanizedOrigin {
  const trimmed = raw.trim();
  try {
    const parsed = new URL(trimmed);
    const protocol = parsed.protocol.toLowerCase();
    const hostname = parsed.hostname;
    const port = parsed.port;

    const isDefaultPort =
      (protocol === "https:" && (port === "" || port === "443")) ||
      (protocol === "http:" && (port === "" || port === "80")) ||
      (protocol === "ssh:" && (port === "" || port === "22"));

    const schemePrefix = protocol === "https:" ? "" : `${protocol}//`;
    const portSuffix = !isDefaultPort && port ? `:${port}` : "";
    const isPunycode = hostname
      .split(".")
      .some((label) => label.toLowerCase().startsWith("xn--"));

    let subdomainPrefix = "";
    let registrableDomain = hostname;

    if (!isIpOrSingleHost(hostname)) {
      const labels = hostname.split(".");
      if (labels.length >= 3) {
        const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`.toLowerCase();
        const registrableCount =
          TWO_LABEL_PUBLIC_SUFFIXES.has(lastTwo) && labels.length >= 3 ? 3 : 2;
        if (labels.length > registrableCount) {
          subdomainPrefix = `${labels.slice(0, labels.length - registrableCount).join(".")}.`;
          registrableDomain = labels.slice(labels.length - registrableCount).join(".");
        }
      }
    }

    const displayText = `${schemePrefix}${subdomainPrefix}${registrableDomain}${portSuffix}`;
    return {
      raw: trimmed,
      schemePrefix,
      subdomainPrefix,
      registrableDomain,
      portSuffix,
      displayText,
      isPunycode,
    };
  } catch {
    const cleaned = trimmed.replace(/:443\/?$/, "").replace(/\/$/, "");
    return {
      raw: trimmed,
      schemePrefix: "",
      subdomainPrefix: "",
      registrableDomain: cleaned,
      portSuffix: "",
      displayText: cleaned,
      isPunycode: cleaned.toLowerCase().includes("xn--"),
    };
  }
}

export function humanizeGroupPath(groupPath: string): string {
  return groupPath
    .split("/")
    .map((segment) => segment.trim())
    .filter(Boolean)
    .join(" / ");
}

export function formatTtlDuration(ttlSec: number): string {
  const clamped = Math.max(1, Math.floor(ttlSec));
  if (clamped < 60) {
    return `${clamped} sec`;
  }
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  if (secs === 0) {
    return `${mins} min`;
  }
  return `${mins} min ${secs} sec`;
}

export function formatPromptCountdown(remainingSec: number): string {
  const clamped = Math.max(0, Math.floor(remainingSec));
  if (clamped <= 0) return "Expired";
  const mins = Math.floor(clamped / 60);
  const secs = clamped % 60;
  if (mins > 0) {
    return `${mins}m ${String(secs).padStart(2, "0")}s`;
  }
  return `${secs}s`;
}

export interface OwnerPromptFieldSpec {
  name: string;
  label: string;
  masked: boolean;
  allowGenerate: boolean;
  multiline: boolean;
  inputType: "text" | "url";
  placeholder: string;
  autoComplete: string;
  required: boolean;
}

const CUSTOM_FIELD_ACRONYMS = new Set(["api", "id", "url", "uri", "totp", "otp", "ssh", "pin", "pat"]);

function humanizeCustomFieldName(name: string): string {
  return name
    .split("_")
    .filter(Boolean)
    .map((part) => {
      const lower = part.toLowerCase();
      if (CUSTOM_FIELD_ACRONYMS.has(lower)) return lower.toUpperCase();
      return lower.charAt(0).toUpperCase() + lower.slice(1);
    })
    .join(" ");
}

/**
 * Maps Appendix A.5 field names to input presentation & security behavior.
 */
export function getOwnerPromptFieldSpec(fieldName: string): OwnerPromptFieldSpec {
  switch (fieldName) {
    case "username":
      return {
        name: "username",
        label: "Username",
        masked: false,
        allowGenerate: false,
        multiline: false,
        inputType: "text",
        placeholder: "e.g. ops@example.com",
        autoComplete: "username",
        required: true,
      };
    case "password":
      return {
        name: "password",
        label: "Password",
        masked: true,
        allowGenerate: true,
        multiline: false,
        inputType: "text",
        placeholder: "Enter or generate a strong password",
        autoComplete: "new-password",
        required: true,
      };
    case "token":
      return {
        name: "token",
        label: "API Token",
        masked: true,
        allowGenerate: false,
        multiline: false,
        inputType: "text",
        placeholder: "Paste token or secret key",
        autoComplete: "off",
        required: true,
      };
    case "totp":
      return {
        name: "totp",
        label: "Authenticator secret (TOTP)",
        masked: true,
        allowGenerate: false,
        multiline: false,
        inputType: "text",
        placeholder: "Base32 seed or otpauth:// URI",
        autoComplete: "off",
        required: true,
      };
    case "url":
      return {
        name: "url",
        label: "Website URL",
        masked: false,
        allowGenerate: false,
        multiline: false,
        inputType: "url",
        placeholder: "https://example.com",
        autoComplete: "url",
        required: true,
      };
    case "notes":
      return {
        name: "notes",
        label: "Notes",
        masked: false,
        allowGenerate: false,
        multiline: true,
        inputType: "text",
        placeholder: "Optional notes",
        autoComplete: "off",
        required: false,
      };
    default:
      return {
        name: fieldName,
        label: humanizeCustomFieldName(fieldName),
        masked: true,
        allowGenerate: false,
        multiline: false,
        inputType: "text",
        placeholder: `Enter ${humanizeCustomFieldName(fieldName).toLowerCase()}`,
        autoComplete: "off",
        required: true,
      };
  }
}

export function normalizeCanonicalOrigin(urlOrOrigin: string): string | null {
  try {
    const parsed = new URL(urlOrOrigin.trim());
    const protocol = parsed.protocol.toLowerCase();
    if (protocol !== "https:" && protocol !== "http:" && protocol !== "ssh:") {
      return null;
    }
    const defaultPort =
      protocol === "https:" ? "443" : protocol === "http:" ? "80" : "22";
    const port = parsed.port || defaultPort;
    const host = parsed.hostname.toLowerCase();
    if (protocol === "ssh:") {
      return `ssh://${host}:${port}`;
    }
    return `${protocol}//${host}:${port}/`;
  } catch {
    return null;
  }
}

export function humanizeOwnerPromptError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err ?? "");
  const trimmed = raw.trim();
  const lower = trimmed.toLowerCase();

  if (lower.includes("409") || lower.includes("conflict") || lower.includes("already handled")) {
    return "This request was already handled on another device.";
  }
  if (lower.includes("410") || lower.includes("expired") || lower.includes("already denied") || lower.includes("already declined")) {
    return "This request has expired or was already declined.";
  }
  if (lower.includes("423") || lower.includes("vault_locked") || lower.includes("vault is locked")) {
    return "The selected vault is locked. Unlock it in Keeper and try again.";
  }
  if (lower.includes("503") || lower.includes("paused")) {
    return "Agent access is currently paused. Resume access to continue.";
  }
  return trimmed || "Unable to complete this request. Please try again.";
}
