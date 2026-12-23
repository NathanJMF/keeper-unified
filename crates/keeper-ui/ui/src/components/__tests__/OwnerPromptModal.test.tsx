import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { OwnerPromptModal } from "../OwnerPromptModal";
import { generateStrongPassword24, humanizeOrigin } from "../../utils/ownerPrompt";
import type { OwnerPromptDto, OwnerPromptVaultSummary } from "../../types";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

function makeVaultPrompt(overrides: Partial<OwnerPromptDto> = {}): OwnerPromptDto {
  const now = Date.now();
  return {
    id: "550e8400-e29b-41d4-a716-446655440000",
    kind: "vault_credential",
    title: "Cloud Hosting Account",
    reason: "Needed to deploy the staging server via API.",
    caller_label: "MCP Agent",
    allowed_origins: ["https://api.example.com:443/"],
    created_at_epoch_ms: now - 5_000,
    expires_at_epoch_ms: now + 295_000,
    remaining_sec: 295,
    vault_credential: {
      group_path: "Business/Hosting",
      url: "https://api.example.com",
      fields: ["username", "password", "totp", "url", "notes", "api_key"],
      preferred_vault_id: null,
    },
    ephemeral: null,
    ...overrides,
  };
}

function makeEphemeralPrompt(overrides: Partial<OwnerPromptDto> = {}): OwnerPromptDto {
  const now = Date.now();
  return {
    id: "660e8400-e29b-41d4-a716-446655440001",
    kind: "ephemeral_secret",
    title: "Authenticator Verification Code",
    reason: "Complete 2FA sign-in for the staging dashboard.",
    caller_label: "MCP Agent",
    allowed_origins: ["https://dash.example.com:443/"],
    created_at_epoch_ms: now - 5_000,
    expires_at_epoch_ms: now + 295_000,
    remaining_sec: 295,
    vault_credential: null,
    ephemeral: {
      secret_kind: "otp",
      ttl_sec: 120,
      consumer_id: "fish",
    },
    ...overrides,
  };
}

const unlockedVaults: OwnerPromptVaultSummary[] = [
  { id: "11111111-1111-4111-8111-111111111111", name: "Personal", locked: false },
  { id: "22222222-2222-4222-8222-222222222222", name: "Work", locked: false },
];

describe("OwnerPromptModal", () => {
  it("renders Add Account to Keeper with humanized origin/folder, masked fields, password generator, collapsed technical details, and Appendix A submit payload", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onDeny = vi.fn().mockResolvedValue(undefined);
    const onGeneratePassword = vi
      .fn()
      .mockResolvedValue("Kp9!mNxQ4#vRtL2$wYzH8@bC");

    const prompt = makeVaultPrompt({
      allowed_origins: [
        "https://api.example.com:443/",
        "https://xn--bcher-kva.example:443/",
      ],
    });

    render(
      <OwnerPromptModal
        prompts={[prompt]}
        vaults={unlockedVaults}
        onSubmit={onSubmit}
        onDeny={onDeny}
        onGeneratePassword={onGeneratePassword}
      />,
    );

    const dialog = screen.getByRole("dialog", { name: "Add Account to Keeper" });
    expect(dialog).toBeTruthy();

    // Primary surface labels: attribution, title, reason, humanized folder, humanized origins
    expect(screen.getByText("MCP Agent")).toBeTruthy();
    expect(screen.getByText("Cloud Hosting Account")).toBeTruthy();
    expect(screen.getByText("Needed to deploy the staging server via API.")).toBeTruthy();
    expect(screen.getByText("Business / Hosting")).toBeTruthy();

    // Humanized origin strips :443/ and preserves IDN punycode verbatim.
    const originChips = dialog.querySelectorAll(".keeper-origin-chip");
    expect(originChips.length).toBe(2);
    expect(originChips[0].textContent).toBe("api.example.com");
    expect(originChips[0].textContent).not.toContain(":443");
    expect(originChips[1].textContent).toBe("xn--bcher-kva.example");

    // Autofocus lands on first input (Username), NOT the primary Save CTA.
    const usernameInput = screen.getByLabelText("Username") as HTMLInputElement;
    const saveBtn = screen.getByRole("button", { name: "Save to Keeper" }) as HTMLButtonElement;
    expect(document.activeElement).toBe(usernameInput);
    expect(document.activeElement).not.toBe(saveBtn);

    // URL input is prefilled from vault_credential.url.
    const urlInput = screen.getByLabelText("Website URL") as HTMLInputElement;
    expect(urlInput.value).toBe("https://api.example.com");

    // Technical details is collapsed by default; raw UUID stays strictly inside <details>.
    const details = dialog.querySelector("details") as HTMLDetailsElement;
    expect(details).toBeTruthy();
    expect(details.open).toBe(false);

    // Primary visible text outside <details> must not leak raw UUID or kp:// prefixes.
    const clone = dialog.cloneNode(true) as HTMLElement;
    clone.querySelector("details")?.remove();
    expect(clone.textContent).not.toContain(prompt.id);
    expect(clone.textContent).not.toContain("kp://");
    expect(clone.textContent).not.toContain("kp-eph://");

    // Password field is masked by default, supports Show/Hide toggle and Generate button.
    const passwordInput = screen.getByLabelText("Password") as HTMLInputElement;
    expect(passwordInput.type).toBe("password");

    const generateBtn = screen.getByRole("button", { name: /Generate/i });
    fireEvent.click(generateBtn);
    await waitFor(() => {
      expect(onGeneratePassword).toHaveBeenCalledTimes(1);
      expect(passwordInput.value).toBe("Kp9!mNxQ4#vRtL2$wYzH8@bC");
      expect(passwordInput.type).toBe("text");
    });

    // Toggle Hide back to password mask.
    const hideBtn = passwordInput
      .closest(".keeper-secret-input-wrap")!
      .querySelector('button[aria-label="Hide secret"]') as HTMLButtonElement;
    fireEvent.click(hideBtn);
    expect(passwordInput.type).toBe("password");

    // Fill remaining required fields & choose Work vault.
    fireEvent.change(screen.getByLabelText("Target Vault"), {
      target: { value: "22222222-2222-4222-8222-222222222222" },
    });
    fireEvent.change(usernameInput, { target: { value: "ops@example.com" } });
    fireEvent.change(screen.getByLabelText("Authenticator secret (TOTP)"), {
      target: { value: "JBSWY3DPEHPK3PXP" },
    });
    fireEvent.change(screen.getByLabelText("API Key"), {
      target: { value: "key_live_demo_value" },
    });

    fireEvent.click(saveBtn);

    await waitFor(() => expect(onSubmit).toHaveBeenCalledTimes(1));
    expect(onSubmit).toHaveBeenCalledWith(prompt.id, {
      vault_id: "22222222-2222-4222-8222-222222222222",
      values: {
        username: "ops@example.com",
        password: "Kp9!mNxQ4#vRtL2$wYzH8@bC",
        totp: "JBSWY3DPEHPK3PXP",
        url: "https://api.example.com",
        api_key: "key_live_demo_value",
      },
    });
  });

  it("renders Vault Locked recovery notice and disables Save to Keeper when zero vaults are unlocked", () => {
    render(
      <OwnerPromptModal
        prompts={[makeVaultPrompt()]}
        vaults={[
          { id: "11111111-1111-4111-8111-111111111111", name: "Personal", locked: true },
        ]}
        onSubmit={vi.fn().mockResolvedValue(undefined)}
        onDeny={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    expect(screen.getByText("Vault Locked")).toBeTruthy();
    const saveBtn = screen.getByRole("button", { name: "Save to Keeper" }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(true);
  });

  it("renders One-Time Code modal with 30s OTP hint, live countdown, consumer indicator, multi-prompt 1 of 2 counter, and Appendix A submit/deny payloads", async () => {
    vi.useFakeTimers();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onDeny = vi.fn().mockResolvedValue(undefined);

    const otpPrompt = makeEphemeralPrompt();
    const vaultPrompt = makeVaultPrompt();

    render(
      <OwnerPromptModal
        prompts={[otpPrompt, vaultPrompt]}
        vaults={unlockedVaults}
        onSubmit={onSubmit}
        onDeny={onDeny}
      />,
    );

    const otpDialog = screen.getByRole("dialog", { name: "One-Time Code" });
    expect(otpDialog).toBeTruthy();
    expect(screen.getByText("1 of 2")).toBeTruthy();
    expect(screen.getByText("Authenticator Verification Code")).toBeTruthy();
    expect(screen.getByText("Complete 2FA sign-in for the staging dashboard.")).toBeTruthy();
    expect(
      screen.getByText(/Never saved · Single-use · Discarded 2 min after sending/i),
    ).toBeTruthy();
    expect(screen.getByText("Respond within 4m 55s")).toBeTruthy();
    expect(otpDialog.querySelector(".keeper-owner-consumer-text")?.textContent).toContain("For Fish");
    expect(
      screen.getByText(
        "If this is a 30s authenticator code, wait for a fresh code before submitting.",
      ),
    ).toBeTruthy();

    // OTP input uses autocomplete="one-time-code" and is masked + focused on open.
    const codeInput = screen.getByLabelText("One-time code") as HTMLInputElement;
    expect(codeInput.type).toBe("password");
    expect(codeInput.getAttribute("autocomplete")).toBe("one-time-code");
    expect(document.activeElement).toBe(codeInput);

    // 300ms Enter-key settle guard blocks premature Enter submission.
    fireEvent.change(codeInput, { target: { value: "482913" } });
    const prematureEnter = new KeyboardEvent("keydown", {
      key: "Enter",
      bubbles: true,
      cancelable: true,
    });
    codeInput.dispatchEvent(prematureEnter);
    expect(prematureEnter.defaultPrevented).toBe(true);
    expect(onSubmit).not.toHaveBeenCalled();

    // Advance 1s -> approval deadline ticks independently while post-submit TTL stays unchanged.
    act(() => {
      vi.advanceTimersByTime(1000);
    });
    expect(
      screen.getByText(/Never saved · Single-use · Discarded 2 min after sending/i),
    ).toBeTruthy();
    expect(screen.getByText("Respond within 4m 54s")).toBeTruthy();

    const settledEnter = new KeyboardEvent("keydown", {
      key: "Enter",
      bubbles: true,
      cancelable: true,
    });
    codeInput.dispatchEvent(settledEnter);
    expect(settledEnter.defaultPrevented).toBe(false);

    // Click Send Once -> submits Appendix A ephemeral payload { secret }.
    fireEvent.click(screen.getByRole("button", { name: "Send Once" }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(onSubmit).toHaveBeenCalledWith(otpPrompt.id, { secret: "482913" });

    // Switch to prompt 2 and test Deny.
    fireEvent.click(screen.getByRole("button", { name: "Next prompt" }));
    expect(screen.getByText("2 of 2")).toBeTruthy();
    expect(screen.getByRole("dialog", { name: "Add Account to Keeper" })).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Deny" }));
    await act(async () => {
      await Promise.resolve();
    });
    expect(onDeny).toHaveBeenCalledWith(vaultPrompt.id, "Declined by owner");
  });

  it("hides the 30s authenticator hint for non-OTP ephemeral secrets and displays clear inline errors for 409/410/423", async () => {
    const onSubmit = vi
      .fn()
      .mockRejectedValueOnce(new Error("409 conflict"))
      .mockRejectedValueOnce(new Error("410 expired"))
      .mockRejectedValueOnce(new Error("423 vault_locked"));

    const tokenPrompt = makeEphemeralPrompt({
      title: "Temporary Deployment Token",
      ephemeral: {
        secret_kind: "token",
        ttl_sec: 120,
        consumer_id: null,
      },
    });

    render(
      <OwnerPromptModal
        prompts={[tokenPrompt]}
        vaults={unlockedVaults}
        onSubmit={onSubmit}
        onDeny={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    expect(screen.getByRole("dialog", { name: "One-Time Token" })).toBeTruthy();
    expect(
      screen.queryByText(/30s authenticator code/i),
    ).toBeNull();

    const tokenInput = screen.getByLabelText("One-time token");
    fireEvent.change(tokenInput, { target: { value: "tok_demo_12345" } });

    const sendBtn = screen.getByRole("button", { name: "Send Once" });

    fireEvent.click(sendBtn);
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain("already handled on another device");
    });

    fireEvent.click(sendBtn);
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain("expired or was already declined");
    });

    fireEvent.click(sendBtn);
    await waitFor(() => {
      expect(screen.getByRole("alert").textContent).toContain("selected vault is locked");
    });
  });

  it("falls back to WebCrypto 24-char unambiguous CSPRNG generator when backend generator rejects", async () => {
    const failingGen = vi.fn().mockRejectedValue(new Error("unavailable"));
    render(
      <OwnerPromptModal
        prompts={[makeVaultPrompt({ vault_credential: { group_path: "Business/Hosting", url: null, fields: ["password"], preferred_vault_id: null } })]}
        vaults={unlockedVaults}
        onSubmit={vi.fn().mockResolvedValue(undefined)}
        onDeny={vi.fn().mockResolvedValue(undefined)}
        onGeneratePassword={failingGen}
      />,
    );

    const passwordInput = screen.getByLabelText("Password") as HTMLInputElement;
    fireEvent.click(screen.getByRole("button", { name: /Generate/i }));

    await waitFor(() => {
      expect(passwordInput.value.length).toBe(24);
    });
    expect(/[A-Z]/.test(passwordInput.value)).toBe(true);
    expect(/[a-z]/.test(passwordInput.value)).toBe(true);
    expect(/[2-9]/.test(passwordInput.value)).toBe(true);
    expect(/[!@#$%^&*\-_=+?]/.test(passwordInput.value)).toBe(true);
    expect(/[0Oo1lI]/.test(passwordInput.value)).toBe(false);
  });

  it("humanizes multi-part TLDs like example.co.uk without splitting registrable domain and excludes lowercase o from fallback password charset", () => {
    const bareUk = humanizeOrigin("https://example.co.uk:443/");
    expect(bareUk.subdomainPrefix).toBe("");
    expect(bareUk.registrableDomain).toBe("example.co.uk");

    const subUk = humanizeOrigin("https://login.example.co.uk:443/");
    expect(subUk.subdomainPrefix).toBe("login.");
    expect(subUk.registrableDomain).toBe("example.co.uk");

    for (let i = 0; i < 30; i += 1) {
      const pw = generateStrongPassword24();
      expect(pw.length).toBe(24);
      expect(/[0Oo1lI]/.test(pw)).toBe(false);
    }
  });

  it("accepts arbitrary alphanumeric and symbol one-time secrets (e.g. backup codes) even when secret_kind is otp with no maxLength or numeric restriction", async () => {
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const otpPrompt = makeEphemeralPrompt({
      ephemeral: {
        secret_kind: "otp",
        ttl_sec: 120,
        consumer_id: "fish",
      },
    });

    render(
      <OwnerPromptModal
        prompts={[otpPrompt]}
        vaults={unlockedVaults}
        onSubmit={onSubmit}
        onDeny={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const codeInput = screen.getByLabelText("One-time code") as HTMLInputElement;
    expect(codeInput.type).toBe("password");
    expect(codeInput.getAttribute("maxlength")).toBeNull();
    expect(codeInput.getAttribute("inputmode")).not.toBe("numeric");
    expect(codeInput.getAttribute("pattern")).toBeNull();

    const complexSecret = "BKUP-9aZ!@#_2026-long-recovery-secret";
    fireEvent.change(codeInput, { target: { value: complexSecret } });
    expect(codeInput.value).toBe(complexSecret);

    // Show/Hide toggle works seamlessly.
    const showBtn = screen.getByRole("button", { name: "Show secret" });
    fireEvent.click(showBtn);
    expect(codeInput.type).toBe("text");

    fireEvent.click(screen.getByRole("button", { name: "Send Once" }));
    await waitFor(() => {
      expect(onSubmit).toHaveBeenCalledWith(otpPrompt.id, { secret: complexSecret });
    });
  });

  it("supports MaskedSecretInput inline Paste button and Show/Hide eye toggle", async () => {
    const readText = vi.fn().mockResolvedValue("914-205");
    Object.defineProperty(navigator, "clipboard", {
      value: { readText },
      configurable: true,
    });

    render(
      <OwnerPromptModal
        prompts={[makeEphemeralPrompt()]}
        vaults={unlockedVaults}
        onSubmit={vi.fn().mockResolvedValue(undefined)}
        onDeny={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const codeInput = screen.getByLabelText("One-time code") as HTMLInputElement;
    expect(codeInput.type).toBe("password");

    fireEvent.click(screen.getByRole("button", { name: "Paste from clipboard" }));
    await waitFor(() => {
      expect(readText).toHaveBeenCalledTimes(1);
      expect(codeInput.value).toBe("914-205");
    });

    fireEvent.click(screen.getByRole("button", { name: "Show secret" }));
    expect(codeInput.type).toBe("text");
    fireEvent.click(screen.getByRole("button", { name: "Hide secret" }));
    expect(codeInput.type).toBe("password");
  });

  it("handles remote Add Account with zero local unlocked vaults, renders Tailscale badge, enforces 750ms keyboard settle guard, and submits via onSubmitRemote without vault_id", async () => {
    vi.useFakeTimers();
    const onSubmit = vi.fn().mockResolvedValue(undefined);
    const onSubmitRemote = vi.fn().mockResolvedValue(undefined);

    const remoteVaultPrompt = makeVaultPrompt({
      vault_credential: {
        group_path: "Business/Hosting",
        url: "https://app.example.com",
        fields: ["username", "password"],
        preferred_vault_id: null,
      },
      remote_return_mode: true,
      remote_source: {
        pairing_label: "dev-vm-01",
        peer_ip: "192.168.50.15",
        transport: "tailscale",
        reported_host: "dev-vm-01",
        reported_agent: "Code Agent",
      },
    });

    render(
      <OwnerPromptModal
        prompts={[remoteVaultPrompt]}
        vaults={[{ id: "v-locked", name: "Local Locked", locked: true }]}
        paused={true}
        onSubmit={onSubmit}
        onSubmitRemote={onSubmitRemote}
        onDeny={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    // Verified Tailscale primary trust badge + clean agent line (no duplicate hostname) rendered
    const remoteBadge = screen.getByRole("status", { name: "Remote request source" });
    expect(remoteBadge.textContent).toContain("Remote · Tailscale · dev-vm-01");
    expect(remoteBadge.textContent).toContain("192.168.50.15");
    expect(remoteBadge.textContent).toContain("Agent: Code Agent");
    expect(remoteBadge.textContent).not.toContain("Reported by VM: dev-vm-01");

    // Local vault selector hidden, Vault Locked warning hidden, Save button enabled even with 0 local unlocked vaults & paused
    expect(screen.queryByLabelText("Target Vault")).toBeNull();
    expect(screen.queryByText("Vault Locked")).toBeNull();
    expect(screen.getByText(/Saves directly to dev-vm-01's Keeper vault/i)).toBeTruthy();
    const saveBtn = screen.getByRole("button", { name: "Save to Keeper" }) as HTMLButtonElement;
    expect(saveBtn.disabled).toBe(false);

    const usernameInput = screen.getByLabelText("Username") as HTMLInputElement;

    // 750ms remote keyboard settle guard blocks premature keystrokes and Enter
    const earlyKey = new KeyboardEvent("keydown", {
      key: "a",
      bubbles: true,
      cancelable: true,
    });
    usernameInput.dispatchEvent(earlyKey);
    expect(earlyKey.defaultPrevented).toBe(true);

    act(() => {
      vi.advanceTimersByTime(500);
    });
    const stillEarlyEnter = new KeyboardEvent("keydown", {
      key: "Enter",
      bubbles: true,
      cancelable: true,
    });
    usernameInput.dispatchEvent(stillEarlyEnter);
    expect(stillEarlyEnter.defaultPrevented).toBe(true);

    // After 750ms total elapsed, keyboard input & Enter are allowed
    act(() => {
      vi.advanceTimersByTime(300);
    });
    const settledKey = new KeyboardEvent("keydown", {
      key: "a",
      bubbles: true,
      cancelable: true,
    });
    usernameInput.dispatchEvent(settledKey);
    expect(settledKey.defaultPrevented).toBe(false);

    fireEvent.change(usernameInput, { target: { value: "alice@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "R3mote!Secret9" } });

    fireEvent.click(saveBtn);
    await act(async () => {
      await Promise.resolve();
    });

    expect(onSubmit).not.toHaveBeenCalled();
    expect(onSubmitRemote).toHaveBeenCalledTimes(1);
    expect(onSubmitRemote).toHaveBeenCalledWith(remoteVaultPrompt.id, {
      values: {
        username: "alice@example.com",
        password: "R3mote!Secret9",
      },
    });
  });
});
