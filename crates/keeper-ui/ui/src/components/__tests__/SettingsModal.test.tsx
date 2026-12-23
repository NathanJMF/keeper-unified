import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { SettingsModal } from "../SettingsModal";
import type {
  AccessSettingsDto,
  PairedRemoteUserDto,
  RemoteReceiverStatusDto,
  VaultSummary,
} from "../../types";

afterEach(() => {
  cleanup();
});

function makeSettings(overrides: Partial<AccessSettingsDto> = {}): AccessSettingsDto {
  return {
    request_popups: true,
    agent_paused: false,
    review_usage: false,
    review_actions: ["use_ssh"],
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
    auto_approve_tier2: false,
    auto_lock_idle_minutes: null,
    lock_on_sleep: false,
    allow_owner_prompts: true,
    autofill_totp: true,
    token_lifespan_days: 3,
    retention_days: 30,
    start_on_startup: false,
    start_unlocked: true,
    unlock_on_desktop_unlock: false,
    resume_on_desktop_unlock: false,
    action_options: [
      {
        key: "list_entries",
        label: "Groups and Entries - Read",
        description: null,
        enabled: true,
        available: true,
      },
      {
        key: "use_https",
        label: "Passwords - HTTPS Requests",
        description: null,
        enabled: true,
        available: true,
      },
      {
        key: "use_networked_command",
        label: "Passwords - Networked Commands",
        description: null,
        enabled: true,
        available: true,
      },
      {
        key: "use_browser",
        label: "Passwords - Browser Sign-ins",
        description: null,
        enabled: true,
        available: true,
      },
      {
        key: "use_ssh",
        label: "Passwords - SSH Commands",
        description: null,
        enabled: false,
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
    mcp_json_snippet:
      '{"mcpServers":{"keeper":{"command":"C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe","args":[]}}}',
    codex_toml_snippet:
      '[mcp_servers.keeper]\ncommand = "C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe"\nargs = []',
    vscode_mcp_json_snippet:
      '{"servers":{"keeper":{"type":"stdio","command":"C:\\\\Program Files\\\\Keeper\\\\keeper-connect.exe","args":[]}}}',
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
    database_path: "C:\\Users\\alice\\Work.kdbx",
    key_file_path: null,
    locked: false,
    has_saved_password: true,
    entry_count: 5,
    group_count: 2,
    recycle_bin_enabled: true,
  },
];

const sampleReceiver: RemoteReceiverStatusDto = {
  enabled: true,
  running: true,
  paused: false,
  owner_label: "alice",
  bind_addr: "192.168.50.10:49321",
  advertise_host: "192.168.50.10",
  port: 49321,
  allow_loopback: false,
  cert_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
  pairings: [
    {
      id: "pair-1",
      label: "dev-vm-01",
      created_at: "2026-12-20T14:30:00Z",
    },
  ],
  last_error: null,
};

const sampleRemoteUsers: PairedRemoteUserDto[] = [
  {
    alias: "alice",
    display_name: "Alice Desktop",
    endpoint_url: "https://192.168.50.10:49321",
    cert_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
    is_default: true,
    allow_loopback: false,
    created_at: "2026-12-20T14:32:00Z",
  },
  {
    alias: "bob",
    display_name: "Bob Laptop",
    endpoint_url: "https://192.168.50.12:49321",
    cert_sha256: "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
    is_default: false,
    allow_loopback: false,
    created_at: "2026-12-21T09:15:00Z",
  },
];

describe("SettingsModal (v0.5.0 5-group tri-state Settings)", () => {
  it("renders WAI-ARIA tri-state parent checkboxes (mixed, true, false) and persists Optional Locking OFF defaults", async () => {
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

    // Group 1 (Autonomous Mode) is expanded and 4 of 5 on -> aria-checked="mixed"
    const autoParent = screen.getByRole("checkbox", {
      name: /Toggle all options in Autonomous Mode \(4 of 5 on\)/i,
    });
    expect(autoParent.getAttribute("aria-checked")).toBe("mixed");

    // Group 3 (Secret Requests & Popups) is all 3 on -> aria-checked="true"
    const popupsParent = screen.getByRole("checkbox", {
      name: /Toggle all options in Secret Requests & Popups \(All 3 on\)/i,
    });
    expect(popupsParent.getAttribute("aria-checked")).toBe("true");

    // Group 4 (Optional Locking) is expanded & OFF by default -> aria-checked="false" + "Never" pill
    const lockParent = screen.getByRole("checkbox", {
      name: /Toggle all options in Optional Locking \(Off\)/i,
    });
    expect(lockParent.getAttribute("aria-checked")).toBe("false");
    expect(screen.getByText("Never")).toBeTruthy();

    const idleSwitch = screen.getByRole("switch", { name: "Auto-lock after inactivity" });
    expect(idleSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(idleSwitch);
    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({ auto_lock_idle_minutes: 15 }),
    );

    const sleepSwitch = screen.getByRole("switch", { name: "Lock vaults when computer sleeps" });
    expect(sleepSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(sleepSwitch);
    await waitFor(() => expect(onUpdateSettings).toHaveBeenCalledWith({ lock_on_sleep: true }));
  });

  it("sends toggle_review_action: [key, false] and [key, true] from Autonomous Mode switches and advanced permissions", async () => {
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

    const httpsSwitch = screen.getByRole("switch", { name: "HTTPS API requests" });
    expect(httpsSwitch.getAttribute("aria-checked")).toBe("true");
    fireEvent.click(httpsSwitch);
    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({
        toggle_review_action: ["use_https", false],
      }),
    );

    const sshSwitch = screen.getByRole("switch", { name: "SSH & SFTP commands" });
    expect(sshSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(sshSwitch);
    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({
        toggle_review_action: ["use_ssh", true],
      }),
    );
  });

  it("renders truthful agent client badges, VS Code snippet, and one-click Install Integration inside Agent Pairing & Network", async () => {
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

    fireEvent.click(screen.getByRole("button", { name: "Expand Agent Pairing & Network" }));

    expect(screen.getByText("Antigravity")).toBeTruthy();
    expect(screen.getByText("Configured")).toBeTruthy();
    expect(screen.getByText("Detected")).toBeTruthy();
    expect(screen.getByText("Not Detected")).toBeTruthy();
    expect(screen.getByText("VS Code MCP Config (mcp.json)")).toBeTruthy();
    expect(screen.getByText("Always on")).toBeTruthy();

    const installButtons = screen.getAllByRole("button", { name: "Install Integration" });
    fireEvent.click(installButtons[1]);
    await waitFor(() => expect(onInstall).toHaveBeenCalledWith("codex"));
    expect(screen.getByText("Installed Keeper integration for Codex.")).toBeTruthy();
  });

  it("supports Receive Remote Prompts pairing URI, protected copy, 0.0.0.0 bind warning, revoke, and Paired Remote Users CRUD", async () => {
    const onCreateRemotePairing = vi.fn().mockResolvedValue({
      pairing: { id: "pair-new", label: "dev-vm-02", created_at: "2026-12-23T18:00:00Z" },
      pairing_uri:
        "keeper-pair://v1?user=alice&url=https%3A%2F%2F192.168.50.10%3A49321&pin=9f86d0&token=kp_rt_once",
    });
    const onCopyPairingUri = vi.fn().mockResolvedValue(undefined);
    const onRevokeRemotePairing = vi.fn().mockResolvedValue({
      ...sampleReceiver,
      pairings: [],
    });
    const onAddRemoteUser = vi.fn().mockResolvedValue(sampleRemoteUsers[0]);
    const onRemoveRemoteUser = vi.fn().mockResolvedValue(undefined);
    const onSetDefaultRemoteUser = vi.fn().mockResolvedValue(undefined);
    const onTestRemoteUser = vi.fn().mockResolvedValue({
      alias: "bob",
      reachable: true,
      latency_ms: 12,
      owner_label: "bob",
      pairing_label: "dev-vm-01",
      remote_version: "0.5.0",
      transport: "tailscale",
      error: null,
    });

    render(
      <SettingsModal
        settings={makeSettings()}
        vaults={sampleVaults}
        remoteReceiver={sampleReceiver}
        remoteUsers={sampleRemoteUsers}
        defaultExpandedGroups={["network-pairing"]}
        onClose={vi.fn()}
        onUpdateSettings={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onUpdateRemoteReceiver={vi.fn().mockResolvedValue(sampleReceiver)}
        onCreateRemotePairing={onCreateRemotePairing}
        onCopyPairingUri={onCopyPairingUri}
        onRevokeRemotePairing={onRevokeRemotePairing}
        onAddRemoteUser={onAddRemoteUser}
        onRemoveRemoteUser={onRemoveRemoteUser}
        onSetDefaultRemoteUser={onSetDefaultRemoteUser}
        onTestRemoteUser={onTestRemoteUser}
      />,
    );

    // Entering 0.0.0.0 bind address displays explicit warning
    const bindInput = screen.getByPlaceholderText("192.168.50.10:49321");
    fireEvent.change(bindInput, { target: { value: "0.0.0.0:49321" } });
    expect(screen.getByText(/Shared-interface warning/i)).toBeTruthy();

    // Pair new Agent VM -> displays one-time URI -> Copy calls protected clipboard
    fireEvent.change(screen.getByLabelText("New Agent VM label"), {
      target: { value: "dev-vm-02" },
    });
    fireEvent.click(screen.getByRole("button", { name: /Pair New Agent VM/i }));
    await waitFor(() => expect(onCreateRemotePairing).toHaveBeenCalledWith("dev-vm-02"));
    expect(screen.getByTestId("created-pairing-uri").textContent).toContain("keeper-pair://v1?");

    fireEvent.click(screen.getByRole("button", { name: "Copy Pairing URI" }));
    await waitFor(() =>
      expect(onCopyPairingUri).toHaveBeenCalledWith(
        "keeper-pair://v1?user=alice&url=https%3A%2F%2F192.168.50.10%3A49321&pin=9f86d0&token=kp_rt_once",
      ),
    );
    expect(screen.getByRole("button", { name: "Copied — clears in 60s" })).toBeTruthy();

    // Revoke existing VM pairing
    fireEvent.click(screen.getByRole("button", { name: "Revoke pairing dev-vm-01" }));
    await waitFor(() => expect(onRevokeRemotePairing).toHaveBeenCalledWith("pair-1"));

    // Test, Set Default, Remove, and Add Remote User via URI
    const testBtns = screen.getAllByRole("button", { name: "Test" });
    fireEvent.click(testBtns[1]);
    await waitFor(() => expect(onTestRemoteUser).toHaveBeenCalledWith("bob"));
    expect(screen.getByText(/Connected \(12ms · tailscale · bob\)/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Set Default" }));
    await waitFor(() => expect(onSetDefaultRemoteUser).toHaveBeenCalledWith("bob"));

    fireEvent.click(screen.getByRole("button", { name: "Remove remote user bob" }));
    await waitFor(() => expect(onRemoveRemoteUser).toHaveBeenCalledWith("bob"));

    fireEvent.change(screen.getByLabelText("Pairing URI"), {
      target: { value: "keeper-pair://v1?user=carol&url=https://192.168.50.20:49321&pin=abc&token=kp_rt_x" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Add Remote User" }));
    await waitFor(() =>
      expect(onAddRemoteUser).toHaveBeenCalledWith({
        pairing_uri: "keeper-pair://v1?user=carol&url=https://192.168.50.20:49321&pin=abc&token=kp_rt_x",
        set_default: true,
      }),
    );
  });

  it("handles Vaults & Startup controls, Forget Saved Password, Remove confirmation, SMB retry notice, and Autonomous Sandbox modal", async () => {
    const onRemoveVault = vi.fn().mockResolvedValue(undefined);
    const onForgetSavedPassword = vi.fn().mockResolvedValue(undefined);
    const onSetAutoUnlock = vi.fn().mockResolvedValue(undefined);
    const onSetAutonomous = vi.fn().mockResolvedValue(undefined);
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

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
        database_path: "C:\\Users\\alice\\ActiveSandbox.kdbx",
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
        settings={makeSettings({ start_on_startup: false })}
        vaults={vaults}
        sessionLockUnavailable
        idleAutoLockMinutes={15}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onForgetSavedPassword={onForgetSavedPassword}
        onSetVaultAutoUnlock={onSetAutoUnlock}
        onSetVaultAutonomousMode={onSetAutonomous}
        onAddVault={vi.fn()}
        onRemoveVault={onRemoveVault}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Expand Vaults & Startup" }));

    expect(screen.getByText(/Session lock monitor unavailable/i)).toBeTruthy();
    expect(screen.getByText(/Waiting for vault file \(SMB retry active\)\.\.\./i)).toBeTruthy();

    fireEvent.click(screen.getByRole("switch", { name: "Open on Startup" }));
    await waitFor(() => expect(onUpdateSettings).toHaveBeenCalledWith({ start_on_startup: true }));

    fireEvent.click(screen.getByRole("button", { name: "Forget Saved Password" }));
    await waitFor(() => expect(onForgetSavedPassword).toHaveBeenCalledWith("vault-auto"));

    fireEvent.click(screen.getByRole("switch", { name: "Auto-unlock on startup (SMB Sandbox)" }));
    await waitFor(() => expect(onSetAutoUnlock).toHaveBeenCalledWith("vault-smb", true));

    // Toggle Autonomous Sandbox ON -> opens confirmation modal
    fireEvent.click(screen.getByRole("switch", { name: "Autonomous Sandbox Mode (SMB Sandbox)" }));
    const modal = screen.getByRole("dialog", {
      name: /Enable Autonomous Sandbox Mode for SMB Sandbox/i,
    });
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
        expect.objectContaining({ interaction_type: "pointer" }),
      ),
    );

    // Toggle Autonomous Sandbox OFF -> immediate disable
    fireEvent.click(screen.getByRole("switch", { name: "Autonomous Sandbox Mode (Active Sandbox)" }));
    await waitFor(() => expect(onSetAutonomous).toHaveBeenCalledWith("vault-auto", false, null));

    // Remove requires confirmation
    const removeBtns = screen.getAllByRole("button", { name: "Remove" });
    fireEvent.click(removeBtns[0]);
    expect(onRemoveVault).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Remove Vault" }));
    await waitFor(() => expect(onRemoveVault).toHaveBeenCalledWith("vault-smb"));
  });

  it("toggles Auto-approve Tier 2 with Extra caution badge and checks/applies verified updates", async () => {
    const onSetTier2 = vi.fn().mockResolvedValue(undefined);
    const onCheckForUpdates = vi.fn().mockResolvedValue({
      current_version: "0.5.0",
      latest_version: "0.5.1",
      status: "update_available",
      repository_url: "https://github.com/example-org/keeper.git",
      release_url: "https://github.com/example-org/keeper/releases/tag/v0.5.1",
      checked_at: 1764346000,
      non_destructive: true,
      notes: "Keeper 0.5.1 is available.",
      msi_download_url:
        "https://github.com/example-org/keeper/releases/download/v0.5.1/Keeper-0.5.1-x64.msi",
      msi_sha256: "a".repeat(64),
    });
    const onApplyUpdate = vi.fn().mockResolvedValue({
      started: true,
      downloaded_path: "C:\\Users\\alice\\AppData\\Local\\Keeper\\updates\\Keeper.msi",
      sha256: "a".repeat(64),
      message: "Verified MSI downloaded and Windows Installer started.",
    });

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
        onCheckForUpdates={onCheckForUpdates}
        onApplyUpdate={onApplyUpdate}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Expand Agent Pairing & Network" }));
    expect(
      screen.getByText(/Caution: passes secrets to approved non-shell local CLIs with streaming output redaction\./i),
    ).toBeTruthy();
    expect(screen.getByText("Extra caution")).toBeTruthy();

    fireEvent.click(screen.getByRole("switch", { name: /Auto-approve Tier 2/i }));
    await waitFor(() => expect(onSetTier2).toHaveBeenCalledWith(true));

    fireEvent.click(screen.getByRole("button", { name: "Check for Updates" }));
    await waitFor(() => expect(onCheckForUpdates).toHaveBeenCalled());
    expect(screen.getByText(/Update Available \(0\.5\.1\)/i)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Download & Install Update" }));
    await waitFor(() =>
      expect(onApplyUpdate).toHaveBeenCalledWith(
        "https://github.com/example-org/keeper/releases/download/v0.5.1/Keeper-0.5.1-x64.msi",
        "a".repeat(64),
      ),
    );
    expect(screen.getByText(/Verified MSI downloaded and Windows Installer started/i)).toBeTruthy();
  });

  it("keeps other Autonomous Mode actions reviewed when enabling one child toggle while review_usage is true", async () => {
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);

    render(
      <SettingsModal
        settings={makeSettings({ review_usage: true, review_actions: [] })}
        vaults={sampleVaults}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const searchSwitch = screen.getByRole("switch", { name: "Read-only secret search" });
    expect(searchSwitch.getAttribute("aria-checked")).toBe("false");
    fireEvent.click(searchSwitch);

    await waitFor(() =>
      expect(onUpdateSettings).toHaveBeenCalledWith({
        toggle_review_action: ["list_entries", true],
      }),
    );

    const calls = onUpdateSettings.mock.calls.map((c) => c[0]);
    expect(calls).toEqual([
      { toggle_review_action: ["use_https", false] },
      { toggle_review_action: ["use_networked_command", false] },
      { toggle_review_action: ["use_browser", false] },
      { toggle_review_action: ["use_ssh", false] },
      { review_usage: false },
      { toggle_review_action: ["list_entries", true] },
    ]);
  });

  it("never silently enables Tier 2 auto-approval when clicking collapsed Agent Pairing & Network parent switch", async () => {
    const onSetTier2 = vi.fn().mockResolvedValue(undefined);
    const onUpdateSettings = vi.fn().mockResolvedValue(undefined);
    const onUpdateRemoteReceiver = vi.fn().mockResolvedValue(sampleReceiver);

    const { rerender } = render(
      <SettingsModal
        settings={makeSettings({ auto_approve_tier2: false })}
        vaults={sampleVaults}
        remoteReceiver={sampleReceiver}
        remoteUsers={sampleRemoteUsers}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onSetAutoApproveTier2={onSetTier2}
        onUpdateRemoteReceiver={onUpdateRemoteReceiver}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    // Mixed (remote ON, tier2 OFF): clicking collapsed parent turns remote OFF and never turns Tier 2 ON
    const networkParentMixed = screen.getByRole("checkbox", {
      name: /Toggle all options in Agent Pairing & Network \(1 of 2 on\)/i,
    });
    fireEvent.click(networkParentMixed);
    await waitFor(() =>
      expect(onUpdateRemoteReceiver).toHaveBeenCalledWith(
        expect.objectContaining({ enabled: false }),
      ),
    );
    expect(onSetTier2).not.toHaveBeenCalled();
    expect(onUpdateSettings).not.toHaveBeenCalledWith(
      expect.objectContaining({ auto_approve_tier2: true }),
    );

    // Both OFF: clicking collapsed parent turns ONLY remoteReceiver ON and never turns Tier 2 ON
    onUpdateRemoteReceiver.mockClear();
    rerender(
      <SettingsModal
        settings={makeSettings({ auto_approve_tier2: false })}
        vaults={sampleVaults}
        remoteReceiver={{ ...sampleReceiver, enabled: false, running: false }}
        remoteUsers={sampleRemoteUsers}
        onClose={vi.fn()}
        onUpdateSettings={onUpdateSettings}
        onSetAutoApproveTier2={onSetTier2}
        onUpdateRemoteReceiver={onUpdateRemoteReceiver}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
      />,
    );

    const networkParentOff = screen.getByRole("checkbox", {
      name: /Toggle all options in Agent Pairing & Network \(Off\)/i,
    });
    fireEvent.click(networkParentOff);
    await waitFor(() =>
      expect(onUpdateRemoteReceiver).toHaveBeenCalledWith(
        expect.objectContaining({ enabled: true }),
      ),
    );
    expect(onSetTier2).not.toHaveBeenCalled();
    expect(onUpdateSettings).not.toHaveBeenCalledWith(
      expect.objectContaining({ auto_approve_tier2: true }),
    );
  });
});
