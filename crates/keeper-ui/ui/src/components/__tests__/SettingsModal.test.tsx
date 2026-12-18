import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SettingsModal } from "../SettingsModal";
import type { AccessSettingsDto, VaultSummary } from "../../types";

afterEach(() => {
  cleanup();
});

function makeSettings(overrides: Partial<AccessSettingsDto> = {}): AccessSettingsDto {
  return {
    request_popups: true,
    agent_paused: false,
    review_usage: false,
    review_actions: [],
    review_results: true,
    auto_approve_guest_actions: [],
    auto_approve_scoped_actions: [],
    token_auto_approval_acknowledged: false,
    auto_approve_tokens: false,
    auto_approve_token_changes: false,
    auto_approve_token_extensions: false,
    auto_approve_extended_lifespans: false,
    auto_approve_token_credential_uses: false,
    auto_approve_token_rotations: false,
    auto_approve_released_entry_restores: false,
    auto_approve_expanded_scoped_actions: false,
    auto_approve_unscoped_edits: false,
    token_lifespan_days: 3,
    retention_days: 30,
    start_on_startup: false,
    start_unlocked: true,
    unlock_on_desktop_unlock: false,
    resume_on_desktop_unlock: false,
    action_options: [
      {
        key: "use_https",
        label: "Passwords - HTTPS Requests",
        description: null,
        enabled: true,
        available: true,
      },
      {
        key: "read_results",
        label: "Results - Read",
        description: "Trust approved endpoints.",
        enabled: false,
        available: true,
      },
    ],
    guest_options: [],
    scoped_options: [],
    token_danger_options: [],
    skill_path: "C:\\Program Files\\Keeper\\skills\\SKILL.md",
    mcp_command: "C:\\Program Files\\Keeper\\keeper-connect.exe",
    mcp_json_snippet: '{"mcpServers":{"keeper":{"command":"C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe","args":[]}}}',
    codex_toml_snippet: '[mcp_servers.keeper]\ncommand = "C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe"\nargs = []',
    vscode_mcp_json_snippet: '{"servers":{"keeper":{"type":"stdio","command":"C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe","args":[]}}}',
    agent_clients: [
      {
        id: "antigravity",
        key: "antigravity",
        label: "Antigravity",
        skill_path: "%USERPROFILE%\\.gemini\\config\\skills\\keeper\\SKILL.md",
        mcp_path: "%USERPROFILE%\\.gemini\\config\\mcp_config.json",
        installed: true,
        configured: true,
      },
      {
        id: "codex",
        key: "codex",
        label: "Codex",
        skill_path: "%USERPROFILE%\\.codex\\skills\\keeper\\SKILL.md",
        mcp_path: "%USERPROFILE%\\.codex\\config.toml",
        installed: true,
        configured: false,
      },
      {
        id: "claude",
        key: "claude",
        label: "Claude Code",
        skill_path: "%USERPROFILE%\\.claude\\skills\\keeper\\SKILL.md",
        mcp_path: "%USERPROFILE%\\.claude.json",
        installed: false,
      },
    ],
    ...overrides,
  };
}

const sampleVaults: VaultSummary[] = [
  {
    id: "vault-1",
    name: "Work Vault",
    database_path: "C:\\Users\\owner\\Work.kdbx",
    key_file_path: null,
    locked: false,
    has_saved_password: true,
    entry_count: 5,
    group_count: 2,
    recycle_bin_enabled: true,
  },
];

describe("SettingsModal", () => {
  it("sends toggle_review_action: [key, true] when enabling auto-approve and [key, false] when disabling", async () => {
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    // Currently enabled: true -> clicking disables auto-approve -> sends [key, false]
    const httpsSwitch = screen.getByRole("switch", { name: "Passwords - HTTPS Requests" });
    expect(httpsSwitch.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(httpsSwitch);
    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({
        toggle_review_action: ["use_https", false],
      }),
    );

    // Currently enabled: false -> clicking enables auto-approve -> sends [key, true]
    const resultsSwitch = screen.getByRole("switch", { name: "Results - Read" });
    expect(resultsSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(resultsSwitch);
    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({
        toggle_review_action: ["read_results", true],
      }),
    );
  });

  it("renders truthful agent client badges, VS Code snippet, and one-click Install Integration", async () => {
    const onInstall = vi.fn().mockResolvedValue({
      client_id: "codex",
      configured: true,
      message: "Installed Keeper integration for Codex.",
    });

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onInstallClientIntegration={onInstall}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /Connect an Agent/i }));

    expect(screen.getByText("Antigravity")).toBeTruthy();
    expect(screen.getByText("Configured")).toBeTruthy();
    expect(screen.getByText("Detected")).toBeTruthy();
    expect(screen.getByText("Not Detected")).toBeTruthy();
    expect(screen.getByText("VS Code MCP Config (mcp.json)")).toBeTruthy();

    const installButtons = screen.getAllByRole("button", { name: "Install Integration" });
    // Second client card is Codex
    fireEvent.click(installButtons[1]);
    await waitFor(() => expect(onInstall).toHaveBeenCalledWith("codex"));
    expect(screen.getByText("Installed Keeper integration for Codex.")).toBeTruthy();
  });

  it("requires confirmation before removing a vault and supports Forget Saved Password", async () => {
    const onRemoveVault = vi.fn().mockResolvedValue(undefined);
    const onForgetSavedPassword = vi.fn().mockResolvedValue(undefined);

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onForgetSavedPassword={onForgetSavedPassword}
        onAddVault={vi.fn()}
        onRemoveVault={onRemoveVault}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /^Vaults$/i }));

    // Forget Saved Password
    fireEvent.click(screen.getByRole("button", { name: "Forget Saved Password" }));
    await waitFor(() => expect(onForgetSavedPassword).toHaveBeenCalledWith("vault-1"));

    // Remove requires confirmation
    fireEvent.click(screen.getByRole("button", { name: "Remove" }));
    expect(onRemoveVault).not.toHaveBeenCalled();
    expect(screen.getByText(/will not be deleted/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Remove Vault" }));
    await waitFor(() => expect(onRemoveVault).toHaveBeenCalledWith("vault-1"));
  });

  it("toggles Open on Startup and displays unavailable lock monitor warning in the Vaults & Lifecycle tab", async () => {
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

    const { rerender } = render(
      <SettingsModal
        settings={makeSettings({ start_on_startup: false })}
        vaults={sampleVaults}
        sessionLockUnavailable
        idleAutoLockMinutes={15}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /^Vaults$/i }));

    expect(screen.getByText(/Session lock monitor unavailable/i)).toBeTruthy();
    expect(screen.getByText(/15-minute idle auto-lock timeout/i)).toBeTruthy();

    const startupSwitch = screen.getByRole("switch", { name: "Open on Startup" });
    expect(startupSwitch.getAttribute("aria-checked")).toBe("false");
    expect(
      screen.getByText(/restoring your previous Agent Access and Auto Approve settings/i),
    ).toBeTruthy();

    fireEvent.click(startupSwitch);
    await waitFor(() => expect(onUpdateSettings).toHaveBeenCalledWith({ start_on_startup: true }));

    rerender(
      <SettingsModal
        settings={makeSettings({ start_on_startup: true })}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const enabledSwitch = screen.getByRole("switch", { name: "Open on Startup" });
    expect(enabledSwitch.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(enabledSwitch);
    await waitFor(() => expect(onUpdateSettings).toHaveBeenCalledWith({ start_on_startup: false }));
  });

  it("toggles Auto-approve Tier 2 with explicit amber risk warning", async () => {
    const onSetTier2 = vi.fn().mockResolvedValue(undefined);
    render(
      <SettingsModal
        settings={makeSettings({ auto_approve_tier2: false })}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onSetAutoApproveTier2={onSetTier2}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    expect(screen.getByText(/Tier 2 risk warning/i)).toBeTruthy();
    const tier2Switch = screen.getByRole("switch", { name: /Auto-approve Tier 2/i });
    expect(tier2Switch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(tier2Switch);
    await waitFor(() => expect(onSetTier2).toHaveBeenCalledWith(true));
  });

  it("checks for updates and launches verified MSI install from the Updates tab", async () => {
    const onCheckForUpdates = vi.fn().mockResolvedValue({
      current_version: "0.1.0",
      latest_version: "0.2.0",
      status: "update_available",
      repository_url: "https://github.com/NathanJMF/keeper-unified.git",
      release_url: "https://github.com/NathanJMF/keeper-unified/releases/tag/v0.2.0",
      checked_at: 1764346000,
      non_destructive: true,
      notes: "KeeperWindows 0.2.0 is available.",
      msi_download_url:
        "https://github.com/NathanJMF/keeper-unified/releases/download/v0.2.0/KeeperWindows-0.2.0-x64.msi",
      msi_sha256: "a".repeat(64),
    });
    const onApplyUpdate = vi.fn().mockResolvedValue({
      started: true,
      downloaded_path: "C:\\Users\\owner\\AppData\\Local\\Keeper\\updates\\KeeperWindows.msi",
      sha256: "a".repeat(64),
      message: "Verified MSI downloaded and Windows Installer started.",
    });

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onCheckForUpdates={onCheckForUpdates}
        onApplyUpdate={onApplyUpdate}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /^Updates$/i }));
    fireEvent.click(screen.getByRole("button", { name: "Check for Updates" }));
    await waitFor(() => expect(onCheckForUpdates).toHaveBeenCalled());
    expect(screen.getByText(/Update Available \(0\.2\.0\)/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Download & Install Update" }));
    await waitFor(() =>
      expect(onApplyUpdate).toHaveBeenCalledWith(
        "https://github.com/NathanJMF/keeper-unified/releases/download/v0.2.0/KeeperWindows-0.2.0-x64.msi",
        "a".repeat(64),
      ),
    );
    expect(screen.getByText(/Verified MSI downloaded and Windows Installer started/i)).toBeTruthy();
  });

  it("handles per-vault Auto-unlock on startup, SMB retry notice, and Autonomous Sandbox Mode password modal + immediate disable", async () => {
    const onSetAutoUnlock = vi.fn().mockResolvedValue(undefined);
    const onSetAutonomous = vi.fn().mockResolvedValue(undefined);

    const vaults: VaultSummary[] = [
      {
        id: "vault-smb",
        name: "SMB Sandbox",
        database_path: "\\\\nas\\vaults\\Sandbox.kdbx",
        key_file_path: null,
        locked: true,
        has_saved_password: false,
        entry_count: 2,
        group_count: 1,
        recycle_bin_enabled: true,
        auto_unlock_on_startup: false,
        autonomous_sandbox: false,
        startup_unlock_status: "retrying",
      },
      {
        id: "vault-auto",
        name: "Active Sandbox",
        database_path: "C:\\Users\\owner\\ActiveSandbox.kdbx",
        key_file_path: null,
        locked: false,
        has_saved_password: true,
        entry_count: 4,
        group_count: 1,
        recycle_bin_enabled: true,
        auto_unlock_on_startup: true,
        autonomous_sandbox: true,
        startup_unlock_status: "unlocked",
      },
    ];

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={vaults}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onSetVaultAutoUnlock={onSetAutoUnlock}
        onSetVaultAutonomousMode={onSetAutonomous}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: /^Vaults$/i }));

    // SMB retry notice, missing keyring password helper, and amber Autonomous badge
    expect(screen.getByText(/Waiting for vault file \(SMB retry active\)\.\.\./i)).toBeTruthy();
    expect(screen.getByText(/No saved keyring password yet/i)).toBeTruthy();
    expect(screen.getByText("Autonomous").className).toContain("autonomous");

    // Toggle Auto-unlock on startup ON for vault-smb
    const autoUnlockSwitch = screen.getByRole("switch", {
      name: "Auto-unlock on startup (SMB Sandbox)",
    });
    expect(autoUnlockSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(autoUnlockSwitch);
    await waitFor(() => expect(onSetAutoUnlock).toHaveBeenCalledWith("vault-smb", true));

    // Toggle Autonomous Sandbox Mode ON for vault-smb -> opens master-password confirmation modal
    const enableAutonomousSwitch = screen.getByRole("switch", {
      name: "Autonomous Sandbox Mode (SMB Sandbox)",
    });
    expect(enableAutonomousSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(enableAutonomousSwitch);
    expect(onSetAutonomous).not.toHaveBeenCalled();

    const modal = screen.getByRole("dialog", {
      name: /Enable Autonomous Sandbox Mode for SMB Sandbox/i,
    });
    expect(within(modal).getByText(/zero-popup agent access/i)).toBeTruthy();
    expect(within(modal).getByText(/agent:deny/i)).toBeTruthy();
    expect(within(modal).getByText(/keeper\.origins/i)).toBeTruthy();

    fireEvent.change(within(modal).getByLabelText("Vault Master Password"), {
      target: { value: "kdbx-master-pw" },
    });
    fireEvent.click(within(modal).getByRole("button", { name: "Enable Autonomous Mode" }), {
      detail: 1,
    });

    await waitFor(() =>
      expect(onSetAutonomous).toHaveBeenCalledWith(
        "vault-smb",
        true,
        "kdbx-master-pw",
        expect.objectContaining({
          interaction_type: "pointer",
          settle_elapsed_ms: expect.any(Number),
          is_trusted: false,
        }),
      ),
    );

    // Toggle Autonomous Sandbox Mode OFF for vault-auto -> calls immediately with null password and no modal
    const disableAutonomousSwitch = screen.getByRole("switch", {
      name: "Autonomous Sandbox Mode (Active Sandbox)",
    });
    expect(disableAutonomousSwitch.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(disableAutonomousSwitch);

    await waitFor(() =>
      expect(onSetAutonomous).toHaveBeenCalledWith("vault-auto", false, null),
    );
    expect(
      screen.queryByRole("dialog", { name: /Enable Autonomous Sandbox Mode/i }),
    ).toBeNull();
  });
});
