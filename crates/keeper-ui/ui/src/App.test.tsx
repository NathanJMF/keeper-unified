import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type {
  AccessSettingsDto,
  AgentStatusDto,
  GroupNode,
  NextPendingApprovalDto,
  OwnerPromptsSnapshotDto,
  PendingReviewItem,
  VaultSummary,
} from "./types";

const eventListeners = new Map<string, Array<(payload: unknown) => void>>();

const apiMocks = vi.hoisted(() => ({
  getStatus: vi.fn(),
  listVaults: vi.fn(),
  listGroups: vi.fn(),
  listEntries: vi.fn(),
  listGrants: vi.fn(),
  listActivity: vi.fn(),
  listPendingReviews: vi.fn(),
  listPendingNextApprovals: vi.fn(),
  decideNextApproval: vi.fn(),
  listPendingOwnerPrompts: vi.fn(),
  submitOwnerPrompt: vi.fn(),
  denyOwnerPrompt: vi.fn(),
  generateOwnerPassword: vi.fn(),
  closeOwnerPromptWindow: vi.fn(),
  listSavedRules: vi.fn(),
  listConsumers: vi.fn(),
  listSecurityAlerts: vi.fn(),
  getSettings: vi.fn(),
  unlockVault: vi.fn(),
  lockVault: vi.fn(),
  lockAllVaults: vi.fn(),
  unlockAllVaults: vi.fn(),
  openReviewModal: vi.fn(),
  closeReviewModal: vi.fn(),
  listenEvent: vi.fn(),
}));

const isTauriRuntimeMock = vi.hoisted(() => vi.fn(() => false));

vi.mock("./api/bridge", () => ({
  isTauriRuntime: isTauriRuntimeMock,
  workspaceApi: apiMocks,
}));

import { App } from "./App";

function emitEvent(name: string, payload: unknown = null) {
  const list = eventListeners.get(name) ?? [];
  for (const cb of list) {
    cb(payload);
  }
}

const baseStatus: AgentStatusDto = {
  agent_paused: false,
  broker_enabled: true,
  desktop_locked: false,
  auto_approve_enabled: false,
  pending_count: 0,
  active_token_count: 0,
  unlocked_vault_count: 1,
  total_vault_count: 2,
  clipboard_clear_in_secs: null,
  notice: null,
  tray_tooltip: "Keeper",
};

const baseSettings: AccessSettingsDto = {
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
  token_lifespan_days: 7,
  retention_days: 30,
  start_on_startup: false,
  start_unlocked: true,
  unlock_on_desktop_unlock: false,
  resume_on_desktop_unlock: false,
  action_options: [],
  guest_options: [],
  scoped_options: [],
  token_danger_options: [],
  skill_path: "",
  mcp_command: "",
  mcp_json_snippet: "",
  codex_toml_snippet: "",
  agent_clients: [],
};

function makeVault(overrides: Partial<VaultSummary>): VaultSummary {
  return {
    id: "vault-work",
    name: "Work Vault",
    database_path: "C:\\Vaults\\Work.kdbx",
    key_file_path: null,
    locked: false,
    has_saved_password: true,
    entry_count: 3,
    group_count: 3,
    recycle_bin_enabled: true,
    auto_unlock_on_startup: true,
    ...overrides,
  };
}

beforeEach(() => {
  eventListeners.clear();
  vi.clearAllMocks();
  isTauriRuntimeMock.mockReturnValue(false);

  apiMocks.getStatus.mockResolvedValue(baseStatus);
  apiMocks.listEntries.mockResolvedValue([]);
  apiMocks.listGrants.mockResolvedValue([]);
  apiMocks.listActivity.mockResolvedValue([]);
  apiMocks.listPendingReviews.mockResolvedValue([]);
  apiMocks.listPendingNextApprovals.mockResolvedValue([]);
  apiMocks.decideNextApproval.mockResolvedValue({
    request_id: "req-1",
    decision: "allow_once",
    decided: true,
    status: baseStatus,
    message: "Approved once.",
  });
  apiMocks.listPendingOwnerPrompts.mockResolvedValue({
    prompts: [],
    vaults: [],
    paused: false,
  } satisfies OwnerPromptsSnapshotDto);
  apiMocks.submitOwnerPrompt.mockResolvedValue(undefined);
  apiMocks.denyOwnerPrompt.mockResolvedValue(undefined);
  apiMocks.generateOwnerPassword.mockResolvedValue("AbCdEfGh2345!@#$JkMnPqRs");
  apiMocks.closeOwnerPromptWindow.mockResolvedValue(undefined);
  apiMocks.listSavedRules.mockResolvedValue([]);
  apiMocks.listConsumers.mockResolvedValue([]);
  apiMocks.listSecurityAlerts.mockResolvedValue([]);
  apiMocks.getSettings.mockResolvedValue(baseSettings);
  apiMocks.listenEvent.mockImplementation(
    async (event: string, cb: (payload: unknown) => void) => {
      const existing = eventListeners.get(event) ?? [];
      existing.push(cb);
      eventListeners.set(event, existing);
      return () => {
        const list = eventListeners.get(event) ?? [];
        eventListeners.set(
          event,
          list.filter((fn) => fn !== cb),
        );
      };
    },
  );
});

afterEach(() => {
  cleanup();
  window.history.replaceState(null, "", "/");
  document.documentElement.removeAttribute("data-theme");
});

describe("App sidebar 1-level auto-expand QoL", () => {
  it("expands unlocked vault 1 level on initial load while keeping subfolders collapsed, preserves manual collapse across refreshes, and re-expands after lock -> unlock", async () => {
    let vaultLocked = false;
    const workGroups: GroupNode[] = [
      {
        id: "grp-prod",
        vault_id: "vault-work",
        parent_id: null,
        name: "Production",
        path: ["Production"],
        entry_count: 0,
        children: [
          {
            id: "grp-ssh",
            vault_id: "vault-work",
            parent_id: "grp-prod",
            name: "SSH & Bastion",
            path: ["Production", "SSH & Bastion"],
            entry_count: 1,
            children: [],
          },
        ],
      },
      {
        id: "grp-staging",
        vault_id: "vault-work",
        parent_id: null,
        name: "Staging",
        path: ["Staging"],
        entry_count: 1,
        children: [],
      },
    ];

    apiMocks.listVaults.mockImplementation(async () => [
      makeVault({ id: "vault-work", name: "Work Vault", locked: vaultLocked }),
    ]);
    apiMocks.listGroups.mockImplementation(async () => (vaultLocked ? [] : workGroups));

    render(<App />);

    const sidebar = screen.getByLabelText("Vaults Sidebar");

    // (a) Initial unlock expands vault 1 level: top-level folders appear immediately.
    await waitFor(() => {
      expect(within(sidebar).getByText("Production")).toBeTruthy();
      expect(within(sidebar).getByText("Staging")).toBeTruthy();
    });

    // (b) Deeper subfolders stay collapsed.
    expect(within(sidebar).queryByText("SSH & Bastion")).toBeNull();

    // (d) Manually collapse the vault via its chevron.
    const vaultRow = within(sidebar).getByRole("treeitem", { name: /Work Vault/i });
    const vaultChevron = vaultRow.querySelector(".keeper-tree-chevron") as HTMLElement;
    fireEvent.click(vaultChevron);

    await waitFor(() => {
      expect(within(sidebar).queryByText("Production")).toBeNull();
    });

    // Subsequent refresh while still unlocked MUST preserve manual collapse!
    await act(async () => {
      emitEvent("workspace:refresh");
    });
    await waitFor(() => {
      expect(apiMocks.listVaults.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
    expect(within(sidebar).queryByText("Production")).toBeNull();

    // (e) Lock the vault -> calm full-screen lock screen appears; unlock again -> must re-expand 1 level!
    vaultLocked = true;
    await act(async () => {
      emitEvent("workspace:refresh");
    });
    await waitFor(() => {
      expect(screen.getByRole("heading", { name: "Unlock Keeper" })).toBeTruthy();
    });

    vaultLocked = false;
    await act(async () => {
      emitEvent("workspace:refresh");
    });
    await waitFor(() => {
      const reopenedSidebar = screen.getByLabelText("Vaults Sidebar");
      expect(within(reopenedSidebar).getByText("Production")).toBeTruthy();
      expect(within(reopenedSidebar).getByText("Staging")).toBeTruthy();
      // Deeper subfolders still stay collapsed after re-unlock.
      expect(within(reopenedSidebar).queryByText("SSH & Bastion")).toBeNull();
    });
  });

  it("auto-expands a vault transitioning from locked -> unlocked", async () => {
    let secondaryLocked = true;
    const secondaryGroups: GroupNode[] = [
      {
        id: "grp-sec-top",
        vault_id: "vault-sec",
        parent_id: null,
        name: "Infrastructure",
        path: ["Infrastructure"],
        entry_count: 1,
        children: [
          {
            id: "grp-sec-child",
            vault_id: "vault-sec",
            parent_id: "grp-sec-top",
            name: "Nested Leaf",
            path: ["Infrastructure", "Nested Leaf"],
            entry_count: 1,
            children: [],
          },
        ],
      },
    ];

    apiMocks.listVaults.mockImplementation(async () => [
      makeVault({ id: "vault-primary", name: "Main Vault", locked: false }),
      makeVault({ id: "vault-sec", name: "Ops Vault", locked: secondaryLocked }),
    ]);
    apiMocks.listGroups.mockImplementation(async (vaultId: string) =>
      vaultId === "vault-sec" && !secondaryLocked ? secondaryGroups : [],
    );

    render(<App />);
    const sidebar = await screen.findByLabelText("Vaults Sidebar");

    await waitFor(() => {
      expect(within(sidebar).getByText(/Ops Vault · Locked/i)).toBeTruthy();
    });
    expect(within(sidebar).queryByText("Infrastructure")).toBeNull();

    secondaryLocked = false;
    await act(async () => {
      emitEvent("workspace:refresh");
    });

    await waitFor(() => {
      expect(within(sidebar).getByText("Infrastructure")).toBeTruthy();
    });
    expect(within(sidebar).queryByText("Nested Leaf")).toBeNull();
  });

  it("skips a single empty Root or case-insensitive vault-name wrapper without expanding grandchildren, and does not skip non-empty wrappers", async () => {
    const rootWrappedGroups: GroupNode[] = [
      {
        id: "grp-root",
        vault_id: "vault-a",
        parent_id: null,
        name: "root",
        path: ["root"],
        entry_count: 0,
        children: [
          {
            id: "grp-a-hosting",
            vault_id: "vault-a",
            parent_id: "grp-root",
            name: "Hosting",
            path: ["root", "Hosting"],
            entry_count: 1,
            children: [
              {
                id: "grp-a-grandchild",
                vault_id: "vault-a",
                parent_id: "grp-a-hosting",
                name: "Grandchild Secret Folder",
                path: ["root", "Hosting", "Grandchild Secret Folder"],
                entry_count: 1,
                children: [],
              },
            ],
          },
        ],
      },
    ];

    const nameWrappedGroups: GroupNode[] = [
      {
        id: "grp-vname",
        vault_id: "vault-b",
        parent_id: null,
        name: "personal vault",
        path: ["personal vault"],
        entry_count: 0,
        children: [
          {
            id: "grp-b-banking",
            vault_id: "vault-b",
            parent_id: "grp-vname",
            name: "Banking",
            path: ["personal vault", "Banking"],
            entry_count: 2,
            children: [
              {
                id: "grp-b-grandchild",
                vault_id: "vault-b",
                parent_id: "grp-b-banking",
                name: "Cards Subfolder",
                path: ["personal vault", "Banking", "Cards Subfolder"],
                entry_count: 1,
                children: [],
              },
            ],
          },
        ],
      },
    ];

    const nonEmptyWrapperGroups: GroupNode[] = [
      {
        id: "grp-nonempty-root",
        vault_id: "vault-c",
        parent_id: null,
        name: "Root",
        path: ["Root"],
        entry_count: 2,
        children: [
          {
            id: "grp-c-hidden",
            vault_id: "vault-c",
            parent_id: "grp-nonempty-root",
            name: "Should Stay Collapsed",
            path: ["Root", "Should Stay Collapsed"],
            entry_count: 1,
            children: [],
          },
        ],
      },
    ];

    apiMocks.listVaults.mockResolvedValue([
      makeVault({ id: "vault-a", name: "Team Vault", locked: false }),
      makeVault({ id: "vault-b", name: "Personal Vault", locked: false }),
      makeVault({ id: "vault-c", name: "Archive Vault", locked: false }),
    ]);
    apiMocks.listGroups.mockImplementation(async (vaultId: string) => {
      if (vaultId === "vault-a") return rootWrappedGroups;
      if (vaultId === "vault-b") return nameWrappedGroups;
      if (vaultId === "vault-c") return nonEmptyWrapperGroups;
      return [];
    });

    render(<App />);
    const sidebar = screen.getByLabelText("Vaults Sidebar");

    await waitFor(() => {
      // Single empty "root" wrapper skipped -> Hosting visible, grandchild NOT visible
      expect(within(sidebar).getByText("Hosting")).toBeTruthy();
      // Single empty vault-name wrapper skipped case-insensitively -> Banking visible, grandchild NOT visible
      expect(within(sidebar).getByText("Banking")).toBeTruthy();
      // Non-empty Root wrapper is visible itself, but its children stay collapsed
      expect(within(sidebar).getByText("Root")).toBeTruthy();
    });

    expect(within(sidebar).queryByText("Grandchild Secret Folder")).toBeNull();
    expect(within(sidebar).queryByText("Cards Subfolder")).toBeNull();
    expect(within(sidebar).queryByText("Should Stay Collapsed")).toBeNull();
  });

  it("opens OwnerPromptModal on owner-prompt:open and avoids colliding with an active ReviewModal", async () => {
    const nowMs = Date.now();
    const pendingSnapshot: OwnerPromptsSnapshotDto = {
      prompts: [
        {
          id: "550e8400-e29b-41d4-a716-446655440000",
          kind: "ephemeral_secret",
          title: "Authenticator Verification Code",
          reason: "Complete 2FA sign-in for the staging dashboard.",
          caller_label: "MCP Agent",
          allowed_origins: ["https://dash.example.com:443/"],
          created_at_epoch_ms: nowMs - 2_000,
          expires_at_epoch_ms: nowMs + 120_000,
          remaining_sec: 120,
          vault_credential: null,
          ephemeral: {
            secret_kind: "otp",
            ttl_sec: 120,
            consumer_id: "fish",
          },
        },
      ],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };

    const reviewItem: PendingReviewItem = {
      request_id: "review-1",
      grant_id: "grant-1",
      kind: "access_request",
      title: "Review Access Request",
      subtitle: null,
      identity: "agent-runner",
      project: "Keeper",
      model: null,
      chat: null,
      note: null,
      requested_at: Math.floor(nowMs / 1000),
      expires_at_ms: null,
      approve_label: "Approve",
      agent_paused: false,
      can_resume: true,
      locked_vaults: [],
      resources: [],
      diff: null,
      extension_summary: null,
      edit_summary: null,
      usage_summary: null,
      technical_details: [],
    };

    let promptsActive = false;
    apiMocks.listVaults.mockResolvedValue([makeVault({ locked: false })]);
    apiMocks.listGroups.mockResolvedValue([]);
    apiMocks.listPendingReviews.mockResolvedValue([reviewItem]);
    apiMocks.openReviewModal.mockResolvedValue(reviewItem);
    apiMocks.listPendingOwnerPrompts.mockImplementation(async () =>
      promptsActive
        ? pendingSnapshot
        : { prompts: [], vaults: [{ id: "vault-work", name: "Work Vault", locked: false }], paused: false },
    );

    render(<App />);

    await waitFor(() => {
      expect(apiMocks.listVaults).toHaveBeenCalled();
    });

    // Fire owner-prompt:open event when a prompt arrives.
    promptsActive = true;
    await act(async () => {
      emitEvent("owner-prompt:open");
    });

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "One-Time Code" })).toBeTruthy();
    });

    // Minimize OwnerPromptModal, open ReviewModal, then trigger owner-prompt:open again ->
    // OwnerPromptModal must NOT collide while ReviewModal is active!
    fireEvent.click(screen.getByRole("button", { name: "Minimize prompt" }));
    await waitFor(() => {
      expect(screen.queryByRole("dialog", { name: "One-Time Code" })).toBeNull();
    });

    fireEvent.click(screen.getByRole("button", { name: /^Access/i }));
    const reviewBtn = await screen.findByRole("button", { name: /Review agent-runner/i });
    fireEvent.click(reviewBtn);

    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "Review Access Request" })).toBeTruthy();
    });

    await act(async () => {
      emitEvent("owner-prompt:open");
    });
    expect(screen.queryByRole("dialog", { name: "One-Time Code" })).toBeNull();
    expect(screen.getByRole("dialog", { name: "Review Access Request" })).toBeTruthy();
  });

  it("does not auto-open OwnerPromptModal when request_popups is false, while still showing the notice bar and allowing manual Open Request", async () => {
    const nowMs = Date.now();
    const pendingSnapshot: OwnerPromptsSnapshotDto = {
      prompts: [
        {
          id: "880e8400-e29b-41d4-a716-446655440003",
          kind: "ephemeral_secret",
          title: "Authenticator Verification Code",
          reason: "Complete 2FA sign-in.",
          caller_label: "MCP Agent",
          allowed_origins: ["https://dash.example.com:443/"],
          created_at_epoch_ms: nowMs - 2_000,
          expires_at_epoch_ms: nowMs + 295_000,
          remaining_sec: 295,
          vault_credential: null,
          ephemeral: {
            secret_kind: "otp",
            ttl_sec: 120,
            consumer_id: "fish",
          },
        },
      ],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };

    apiMocks.listVaults.mockResolvedValue([makeVault({ locked: false })]);
    apiMocks.listGroups.mockResolvedValue([]);
    apiMocks.getSettings.mockResolvedValue({ ...baseSettings, request_popups: false });
    apiMocks.listPendingOwnerPrompts.mockResolvedValue(pendingSnapshot);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Pending owner request: Authenticator Verification Code/i)).toBeTruthy();
    });
    expect(screen.queryByRole("dialog", { name: "One-Time Code" })).toBeNull();

    // Manual click on Open Request still opens the modal cleanly.
    fireEvent.click(screen.getByRole("button", { name: "Open Request" }));
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "One-Time Code" })).toBeTruthy();
    });
  });

  it("does not auto-open duplicate in-window OwnerPromptModal on workspace:refresh inside Tauri runtime, while honoring manual Open Request and owner-prompt:open", async () => {
    isTauriRuntimeMock.mockReturnValue(true);
    const nowMs = Date.now();
    const pendingSnapshot: OwnerPromptsSnapshotDto = {
      prompts: [
        {
          id: "990e8400-e29b-41d4-a716-446655440004",
          kind: "ephemeral_secret",
          title: "Authenticator Verification Code",
          reason: "Complete 2FA sign-in.",
          caller_label: "MCP Agent",
          allowed_origins: ["https://dash.example.com:443/"],
          created_at_epoch_ms: nowMs - 2_000,
          expires_at_epoch_ms: nowMs + 295_000,
          remaining_sec: 295,
          vault_credential: null,
          ephemeral: {
            secret_kind: "otp",
            ttl_sec: 120,
            consumer_id: "fish",
          },
        },
      ],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };

    apiMocks.listVaults.mockResolvedValue([makeVault({ locked: false })]);
    apiMocks.listGroups.mockResolvedValue([]);
    apiMocks.getSettings.mockResolvedValue({ ...baseSettings, request_popups: true });
    apiMocks.listPendingOwnerPrompts.mockResolvedValue(pendingSnapshot);

    render(<App />);

    await waitFor(() => {
      expect(screen.getByText(/Pending owner request: Authenticator Verification Code/i)).toBeTruthy();
    });
    expect(screen.queryByRole("dialog", { name: "One-Time Code" })).toBeNull();

    // Explicit owner-prompt:open event still opens the modal in Tauri.
    await act(async () => {
      emitEvent("owner-prompt:open");
    });
    await waitFor(() => {
      expect(screen.getByRole("dialog", { name: "One-Time Code" })).toBeTruthy();
    });
  });
});

describe("App standalone ?mode=owner-prompt OS popup window", () => {
  it("renders standalone OwnerPromptModal without main workspace, accepts flexible alphanumeric/symbol OTP backup codes, and closes window when resolved or dismissed", async () => {
    window.history.replaceState(null, "", "/?mode=owner-prompt&theme=light");
    const nowMs = Date.now();
    const otpSnapshot: OwnerPromptsSnapshotDto = {
      prompts: [
        {
          id: "770e8400-e29b-41d4-a716-446655440002",
          kind: "ephemeral_secret",
          title: "2FA Recovery or TOTP Code",
          reason: "Complete sign-in to the staging dashboard.",
          caller_label: "MCP Agent",
          allowed_origins: ["https://dash.example.com:443/"],
          created_at_epoch_ms: nowMs - 2_000,
          expires_at_epoch_ms: nowMs + 120_000,
          remaining_sec: 120,
          vault_credential: null,
          ephemeral: {
            secret_kind: "otp",
            ttl_sec: 120,
            consumer_id: "fish",
          },
        },
      ],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };

    let currentSnapshot: OwnerPromptsSnapshotDto = {
      prompts: [],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };
    apiMocks.listPendingOwnerPrompts.mockImplementation(async () => currentSnapshot);
    apiMocks.listPendingNextApprovals.mockResolvedValue([]);

    render(<App />);

    // Theme parameter is honored and main workspace sidebar is NOT rendered.
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(screen.queryByLabelText("Vaults Sidebar")).toBeNull();

    // Pre-warmed empty state must NOT close window prematurely.
    await waitFor(() => {
      expect(apiMocks.listPendingOwnerPrompts).toHaveBeenCalled();
    });
    expect(screen.getByText(/Waiting for owner prompt/i)).toBeTruthy();
    expect(apiMocks.closeOwnerPromptWindow).not.toHaveBeenCalled();

    // Live push via Tauri "owner-prompt:load" renders standalone OwnerPromptModal with no backdrop.
    currentSnapshot = otpSnapshot;
    await act(async () => {
      emitEvent("owner-prompt:load", otpSnapshot);
    });

    const dialog = await screen.findByRole("dialog", { name: "One-Time Code" });
    expect(dialog.className).toContain("keeper-owner-modal-standalone");
    expect(document.querySelector(".keeper-modal-backdrop")).toBeNull();
    expect(screen.queryByLabelText("Vaults Sidebar")).toBeNull();

    // Flexible one-time secret input accepts long alphanumeric+symbol backup codes even for otp.
    const input = screen.getByLabelText("One-time code") as HTMLInputElement;
    expect(input.type).toBe("password");
    expect(input.getAttribute("maxlength")).toBeNull();
    expect(input.getAttribute("inputmode")).not.toBe("numeric");

    const backupCode = "REC-9A8B!@#7c6D-long-backup";
    fireEvent.change(input, { target: { value: backupCode } });
    expect(input.value).toBe(backupCode);

    // Dismiss button calls closeOwnerPromptWindow directly.
    fireEvent.click(screen.getByRole("button", { name: "Close prompt" }));
    await waitFor(() => {
      expect(apiMocks.closeOwnerPromptWindow).toHaveBeenCalledTimes(1);
    });

    // Re-load prompt and submit -> when queue becomes empty, closeOwnerPromptWindow is invoked.
    await act(async () => {
      emitEvent("owner-prompt:load", otpSnapshot);
    });
    const refreshedInput = screen.getByLabelText("One-time code") as HTMLInputElement;
    fireEvent.change(refreshedInput, { target: { value: backupCode } });

    currentSnapshot = {
      prompts: [],
      vaults: [{ id: "vault-work", name: "Work Vault", locked: false }],
      paused: false,
    };
    fireEvent.click(screen.getByRole("button", { name: "Send Once" }));

    await waitFor(() => {
      expect(apiMocks.submitOwnerPrompt).toHaveBeenCalledWith(
        "770e8400-e29b-41d4-a716-446655440002",
        { secret: backupCode },
      );
      expect(apiMocks.closeOwnerPromptWindow).toHaveBeenCalledTimes(2);
    });
  });

  it("renders Next JIT Approval Decision Card in standalone ?mode=owner-prompt when no owner prompts are pending and closes window after decision", async () => {
    window.history.replaceState(null, "", "/?mode=owner-prompt");
    const jitApproval: NextPendingApprovalDto = {
      request_id: "next-jit-popup-1",
      tier: "tier1_proxy",
      tier_group: "tier1",
      tier_label: "Proxy-only (secret hidden)",
      summary: "Run git push using GitHub Release Token",
      rule_preview: "Allow Proxy-only use of 'GitHub Release Token' to https://api.github.com via 'git'",
      can_always_allow: true,
      always_allow_blocked_reason: null,
      vault_id: "vault-work",
      entry_id: "ent-github-pat",
      entry_title: "GitHub Release Token",
      origins: ["https://api.github.com"],
      executable_name: "git",
      status: "pending",
      expires_at_unix: Math.floor(Date.now() / 1000) + 300,
    };

    let pendingApprovals: NextPendingApprovalDto[] = [];
    apiMocks.listPendingOwnerPrompts.mockResolvedValue({
      prompts: [],
      vaults: [],
      paused: false,
    });
    apiMocks.listPendingNextApprovals.mockImplementation(async () => pendingApprovals);

    render(<App />);
    expect(screen.queryByLabelText("Vaults Sidebar")).toBeNull();
    await waitFor(() => {
      expect(apiMocks.listPendingNextApprovals).toHaveBeenCalled();
    });

    // Live update via Tauri "next-approval:load" displays the standalone JIT approval dialog.
    pendingApprovals = [jitApproval];
    await act(async () => {
      emitEvent("next-approval:load", pendingApprovals);
    });

    const dialog = await screen.findByRole("dialog", { name: "Agent Approval Request" });
    expect(dialog.className).toContain("keeper-owner-modal-standalone");
    expect(
      within(dialog).getByRole("region", { name: "Approval request for GitHub Release Token" }),
    ).toBeTruthy();
    expect(within(dialog).getByText(/Password hidden · Origin-locked/i)).toBeTruthy();
    expect(within(dialog).queryByText(/Tier 1 · Secret Hidden/i)).toBeNull();
    expect(within(dialog).queryByText(/Default focus: Deny/i)).toBeNull();

    // Approve once via trusted mouse click -> resolves queue and invokes closeOwnerPromptWindow.
    const allowOnceBtn = within(dialog).getByRole("button", { name: "Allow Once" });
    const reactPropsKey = Object.keys(allowOnceBtn).find((k) => k.startsWith("__reactProps$"))!;
    const btnProps = (
      allowOnceBtn as unknown as Record<string, Record<string, (...args: unknown[]) => void>>
    )[reactPropsKey];

    pendingApprovals = [];
    await act(async () => {
      btnProps.onPointerUp?.({ isTrusted: true, pointerType: "mouse" });
      await btnProps.onClick?.({
        preventDefault: () => {},
        nativeEvent: { isTrusted: true, pointerType: "mouse", detail: 1 },
      });
    });

    await waitFor(() => {
      expect(apiMocks.decideNextApproval).toHaveBeenCalledWith(
        expect.objectContaining({
          request_id: "next-jit-popup-1",
          decision: "allow_once",
          interaction_type: "mouse",
          is_trusted: true,
        }),
      );
      expect(apiMocks.closeOwnerPromptWindow).toHaveBeenCalledTimes(1);
    });
  });
});
