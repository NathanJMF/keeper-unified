import React from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { AutonomousModeModal } from "../AutonomousModeModal";
import { VaultsView } from "../VaultsView";
import type { EntryDetail, EntryRow, GroupNode, VaultSummary } from "../../types";

afterEach(() => {
  cleanup();
});

const sampleVault: VaultSummary = {
  id: "vault-1",
  name: "Work Vault",
  database_path: "C:\\Users\\owner\\Work.kdbx",
  key_file_path: null,
  locked: false,
  has_saved_password: true,
  entry_count: 1,
  group_count: 1,
  recycle_bin_enabled: true,
};

const sampleGroups: GroupNode[] = [
  {
    id: "grp-1",
    vault_id: "vault-1",
    parent_id: null,
    name: "Production",
    path: ["Production"],
    entry_count: 1,
    children: [],
  },
];

const sampleEntries: EntryRow[] = [
  {
    id: "ent-1",
    vault_id: "vault-1",
    group_id: "grp-1",
    group_path: ["Production"],
    title: "API Key",
    username: "ops",
    url: "https://api.example.com",
    created_at: 1764300000,
    modified_at: 1764300000,
    has_password: true,
    has_totp: false,
  },
];

const sampleDetail: EntryDetail = {
  ...sampleEntries[0],
  notes: "Production API key",
  totp_remaining_seconds: null,
  custom_attribute_keys: [],
  attachments: [],
  actions: [],
};

describe("VaultsView owner vault CRUD", () => {
  it("creates, edits, and deletes entries and creates folders", async () => {
    const onCreateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      id: "ent-2",
      title: "New Service",
      username: "svc-user",
    });
    const onUpdateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      title: "API Key Updated",
    });
    const onDeleteEntry = vi.fn().mockResolvedValue(undefined);
    const onCreateGroup = vi.fn().mockResolvedValue({
      id: "grp-2",
      vault_id: "vault-1",
      parent_id: null,
      name: "Staging",
      path: ["Staging"],
      entry_count: 0,
      children: [],
    });
    const onLoadDetail = vi.fn().mockResolvedValue(sampleDetail);

    render(
      <VaultsView
        vault={sampleVault}
        groups={sampleGroups}
        selectedGroup={null}
        entries={sampleEntries}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={onLoadDetail}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCreateEntry={onCreateEntry}
        onUpdateEntry={onUpdateEntry}
        onDeleteEntry={onDeleteEntry}
        onCreateGroup={onCreateGroup}
      />,
    );

    // 1. Create Folder
    fireEvent.click(screen.getByRole("button", { name: /\+ New Folder/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. Production APIs"), {
      target: { value: "Staging" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Folder" }));
    await waitFor(() =>
      expect(onCreateGroup).toHaveBeenCalledWith({
        vault_id: "vault-1",
        parent_id: null,
        name: "Staging",
      }),
    );

    // 2. Create Entry
    fireEvent.click(screen.getByRole("button", { name: /\+ New Entry/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "New Service" },
    });
    fireEvent.change(screen.getByPlaceholderText("Optional username or account"), {
      target: { value: "svc-user" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create Entry" }));
    await waitFor(() =>
      expect(onCreateEntry).toHaveBeenCalledWith(
        expect.objectContaining({
          vault_id: "vault-1",
          group_id: "grp-1",
          title: "New Service",
          username: "svc-user",
          generate_password: true,
        }),
      ),
    );

    // 3. Edit Entry from opened detail drawer
    fireEvent.click(screen.getByRole("button", { name: "Edit Entry" }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "API Key Updated" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save Changes" }));
    await waitFor(() =>
      expect(onUpdateEntry).toHaveBeenCalledWith(
        expect.objectContaining({
          vault_id: "vault-1",
          entry_id: "ent-2",
          title: "API Key Updated",
        }),
      ),
    );

    // 4. Delete Entry with confirmation
    fireEvent.click(screen.getByRole("button", { name: /^Delete$/i }));
    expect(onDeleteEntry).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Delete Entry" }));
    await waitFor(() => expect(onDeleteEntry).toHaveBeenCalledWith("vault-1", "ent-1"));
  });

  it("refreshes open entry detail drawer live and closes it if the entry was recycled", async () => {
    const updatedDetail: EntryDetail = {
      ...sampleDetail,
      title: "Ronin Studio Cloud Key",
      group_id: "grp-ronin",
      group_path: ["Ronin Games"],
    };
    const onLoadDetail = vi
      .fn()
      .mockResolvedValueOnce(sampleDetail)
      .mockResolvedValueOnce(updatedDetail)
      .mockRejectedValueOnce(new Error("Entry ent-1 not found."));

    const baseProps = {
      vault: sampleVault,
      groups: sampleGroups,
      selectedGroup: null,
      entries: sampleEntries,
      searchQuery: "",
      searchInputRef: React.createRef<HTMLInputElement>(),
      onSearchChange: vi.fn(),
      onUnlockVault: vi.fn().mockResolvedValue(undefined),
      onLockVault: vi.fn().mockResolvedValue(undefined),
      onOpenAddVault: vi.fn(),
      onRemoveVault: vi.fn().mockResolvedValue(undefined),
      onLoadDetail,
      onCopyPassword: vi.fn().mockResolvedValue({
        vault_id: "vault-1",
        entry_id: "ent-1",
        kind: "password" as const,
        ttl_seconds: 30,
        message: "Copied",
      }),
      onCopyTotp: vi.fn().mockResolvedValue({
        vault_id: "vault-1",
        entry_id: "ent-1",
        kind: "totp" as const,
        ttl_seconds: 30,
        message: "Copied",
      }),
    };

    const { rerender } = render(<VaultsView {...baseProps} refreshVersion={1} />);

    // Open the entry detail drawer.
    fireEvent.click(screen.getByText("API Key"));
    await waitFor(() =>
      expect(screen.getByRole("complementary", { name: "Entry Details" })).toBeTruthy(),
    );
    expect(onLoadDetail).toHaveBeenCalledTimes(1);

    // Live broker edit updates title & folder and bumps refreshVersion -> drawer refreshes live!
    rerender(
      <VaultsView
        {...baseProps}
        entries={[
          {
            ...sampleEntries[0],
            title: "Ronin Studio Cloud Key",
            group_id: "grp-ronin",
            group_path: ["Ronin Games"],
          },
        ]}
        refreshVersion={2}
      />,
    );

    await waitFor(() => expect(onLoadDetail).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Ronin Studio Cloud Key" })).toBeTruthy(),
    );
    expect(screen.getByText(/Work Vault · Ronin Games/)).toBeTruthy();

    // Live broker recycle removes the entry -> drawer closes cleanly instead of showing stale data.
    rerender(<VaultsView {...baseProps} entries={[]} refreshVersion={3} />);

    await waitFor(() => expect(onLoadDetail).toHaveBeenCalledTimes(3));
    await waitFor(() =>
      expect(screen.queryByRole("complementary", { name: "Entry Details" })).toBeNull(),
    );
  });

  it("displays copy password and copy TOTP errors cleanly in drawer feedback", async () => {
    const totpDetail: EntryDetail = {
      ...sampleDetail,
      has_totp: true,
      totp_remaining_seconds: 20,
    };
    const onCopyPassword = vi.fn().mockRejectedValue(new Error("Clipboard unavailable"));
    const onCopyTotp = vi.fn().mockRejectedValue(new Error("TOTP secret invalid"));

    render(
      <VaultsView
        vault={sampleVault}
        groups={sampleGroups}
        selectedGroup={null}
        entries={[{ ...sampleEntries[0], has_totp: true }]}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(totpDetail)}
        onCopyPassword={onCopyPassword}
        onCopyTotp={onCopyTotp}
      />,
    );

    fireEvent.click(screen.getByText("API Key"));
    await waitFor(() =>
      expect(screen.getByRole("complementary", { name: "Entry Details" })).toBeTruthy(),
    );

    fireEvent.click(screen.getByRole("button", { name: /Copy Password/i }));
    await waitFor(() => expect(screen.getByText("Clipboard unavailable")).toBeTruthy());

    fireEvent.click(screen.getByRole("button", { name: /Copy TOTP/i }));
    await waitFor(() => expect(screen.getByText("TOTP secret invalid")).toBeTruthy());
  });

  it("supports collapsed Agent Policy section in EntryEditorModal", async () => {
    const onCreateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      id: "ent-policy",
      title: "Policy Entry",
      agent_denied: true,
      keeper_origins: ["https://api.github.com"],
      keeper_tier: "proxy",
      keeper_env_map: { GITHUB_TOKEN: "password" },
    });

    render(
      <VaultsView
        vault={sampleVault}
        groups={sampleGroups}
        selectedGroup={null}
        entries={sampleEntries}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(sampleDetail)}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCreateEntry={onCreateEntry}
        onUpdateEntry={vi.fn().mockResolvedValue(sampleDetail)}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "+ New Entry" }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "Policy Entry" },
    });

    // Agent Policy section starts collapsed
    const policySummary = screen.getByText("Agent Policy");
    const detailsEl = policySummary.closest("details") as HTMLDetailsElement;
    expect(detailsEl.open).toBe(false);
    fireEvent.click(policySummary);

    fireEvent.click(screen.getByLabelText(/Hide from AI agents/i));
    fireEvent.change(screen.getByPlaceholderText(/https:\/\/api\.github\.com/i), {
      target: { value: "https://api.github.com" },
    });
    fireEvent.change(screen.getByLabelText(/Preferred Tier/i), {
      target: { value: "proxy" },
    });
    fireEvent.change(screen.getByPlaceholderText("GITHUB_TOKEN=password"), {
      target: { value: "GITHUB_TOKEN=password" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Create Entry" }));
    await waitFor(() =>
      expect(onCreateEntry).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Policy Entry",
          agent_denied: true,
          keeper_origins: ["https://api.github.com"],
          keeper_tier: "proxy",
          keeper_env_map: { GITHUB_TOKEN: "password" },
        }),
      ),
    );
  });

  it("renders amber Autonomous badge/banner and supports SMB startup retrying notice and Autonomous Mode modal", async () => {
    const onSetAutoUnlock = vi.fn().mockResolvedValue(undefined);
    const onSetAutonomous = vi.fn().mockResolvedValue(undefined);

    const autonomousVault: VaultSummary = {
      ...sampleVault,
      id: "vault-auto",
      name: "Agent Sandbox",
      autonomous_sandbox: true,
      auto_unlock_on_startup: true,
      startup_unlock_status: "unlocked",
    };

    const { rerender } = render(
      <VaultsView
        vault={autonomousVault}
        groups={sampleGroups}
        selectedGroup={null}
        entries={sampleEntries}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onSetVaultAutoUnlock={onSetAutoUnlock}
        onSetVaultAutonomousMode={onSetAutonomous}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(sampleDetail)}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-auto",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-auto",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
      />,
    );

    // Amber Autonomous badge & prominent banner visible
    const badge = screen.getByText("Autonomous");
    expect(badge.className).toContain("autonomous");
    expect(screen.getByText("Autonomous Mode Active")).toBeTruthy();

    // Turning OFF calls set_vault_autonomous_mode(..., false, null) immediately without modal
    fireEvent.click(screen.getByRole("switch", { name: "Autonomous Sandbox Mode" }));
    await waitFor(() => expect(onSetAutonomous).toHaveBeenCalledWith("vault-auto", false, null));

    // Locked SMB retrying vault renders SMB retry notice & opens confirmation modal when turning Autonomous ON
    const retryingVault: VaultSummary = {
      ...sampleVault,
      id: "vault-smb",
      name: "NAS Vault",
      locked: true,
      has_saved_password: true,
      autonomous_sandbox: false,
      auto_unlock_on_startup: true,
      startup_unlock_status: "retrying",
    };

    rerender(
      <VaultsView
        vault={retryingVault}
        groups={[]}
        selectedGroup={null}
        entries={[]}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={vi.fn().mockResolvedValue(undefined)}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onSetVaultAutoUnlock={onSetAutoUnlock}
        onSetVaultAutonomousMode={onSetAutonomous}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(sampleDetail)}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-smb",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-smb",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
      />,
    );

    expect(
      screen.getAllByText(/Waiting for vault file \(SMB retry active\)\.\.\./i).length,
    ).toBeGreaterThanOrEqual(1);
    expect(screen.queryByText("Autonomous Mode Active")).toBeNull();

    // Toggling Autonomous ON opens master-password confirmation modal
    fireEvent.click(screen.getByRole("switch", { name: "Autonomous Sandbox Mode" }));
    expect(
      screen.getByRole("dialog", { name: /Enable Autonomous Sandbox Mode for NAS Vault/i }),
    ).toBeTruthy();
    fireEvent.change(screen.getByLabelText("Vault Master Password"), {
      target: { value: "nas-master-pw" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Enable Autonomous Mode" }), { detail: 1 });
    await waitFor(() =>
      expect(onSetAutonomous).toHaveBeenCalledWith(
        "vault-smb",
        true,
        "nas-master-pw",
        expect.objectContaining({
          interaction_type: "pointer",
          settle_elapsed_ms: expect.any(Number),
          is_trusted: false,
        }),
      ),
    );
  });

  it("AutonomousModeModal forwards trusted pointer and settled keyboard interaction provenance", async () => {
    vi.useFakeTimers();
    try {
      const onConfirm = vi.fn().mockResolvedValue(undefined);
      render(
        <AutonomousModeModal
          vault={sampleVault}
          onCancel={vi.fn()}
          onConfirm={onConfirm}
        />,
      );

      fireEvent.change(screen.getByLabelText("Vault Master Password"), {
        target: { value: "master-1" },
      });
      act(() => {
        vi.advanceTimersByTime(820);
      });

      const dialog = screen.getByRole("dialog", {
        name: /Enable Autonomous Sandbox Mode for Work Vault/i,
      });
      const formKey = Object.keys(dialog).find((k) => k.startsWith("__reactProps$"))!;
      const formProps = (
        dialog as unknown as Record<string, Record<string, (...args: unknown[]) => unknown>>
      )[formKey];

      // Trusted keyboard submission after >750ms settle delay
      await act(async () => {
        await formProps.onSubmit?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true },
        });
      });

      expect(onConfirm).toHaveBeenCalledWith(
        "vault-1",
        "master-1",
        expect.objectContaining({
          interaction_type: "keyboard",
          is_trusted: true,
        }),
      );
      expect(onConfirm.mock.calls[0][2].settle_elapsed_ms).toBeGreaterThanOrEqual(800);

      // Trusted pointer click submission
      fireEvent.change(screen.getByLabelText("Vault Master Password"), {
        target: { value: "master-2" },
      });
      const submitBtn = screen.getByRole("button", { name: "Enable Autonomous Mode" });
      const btnKey = Object.keys(submitBtn).find((k) => k.startsWith("__reactProps$"))!;
      const btnProps = (
        submitBtn as unknown as Record<string, Record<string, (...args: unknown[]) => unknown>>
      )[btnKey];

      await act(async () => {
        btnProps.onPointerUp?.({
          nativeEvent: { isTrusted: true, pointerType: "mouse" },
        });
        const freshFormProps = (
          dialog as unknown as Record<string, Record<string, (...args: unknown[]) => unknown>>
        )[formKey];
        await freshFormProps.onSubmit?.({
          preventDefault: () => {},
          nativeEvent: { isTrusted: true },
        });
      });

      expect(onConfirm).toHaveBeenLastCalledWith(
        "vault-1",
        "master-2",
        expect.objectContaining({
          interaction_type: "pointer",
          is_trusted: true,
          settle_elapsed_ms: expect.any(Number),
        }),
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("Unlock modal shows busy state while unlocking and closes once resolved", async () => {
    let resolveUnlock!: () => void;
    const onUnlockVault = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveUnlock = resolve;
        }),
    );
    const lockedVault: VaultSummary = {
      ...sampleVault,
      id: "vault-locked",
      name: "Locked Vault",
      locked: true,
      has_saved_password: false,
    };

    render(
      <VaultsView
        vault={lockedVault}
        groups={[]}
        selectedGroup={null}
        entries={[]}
        searchQuery=""
        searchInputRef={React.createRef<HTMLInputElement>()}
        onSearchChange={vi.fn()}
        onUnlockVault={onUnlockVault}
        onLockVault={vi.fn().mockResolvedValue(undefined)}
        onOpenAddVault={vi.fn()}
        onRemoveVault={vi.fn().mockResolvedValue(undefined)}
        onLoadDetail={vi.fn().mockResolvedValue(sampleDetail)}
        onCopyPassword={vi.fn().mockResolvedValue({
          vault_id: "vault-locked",
          entry_id: "ent-1",
          kind: "password",
          ttl_seconds: 30,
          message: "Copied",
        })}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-locked",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
      />,
    );

    fireEvent.click(screen.getByRole("button", { name: "Unlock Locked Vault" }));
    expect(screen.getByText("Unlock Locked Vault", { selector: "strong" })).toBeTruthy();

    fireEvent.change(screen.getByPlaceholderText("Enter database password"), {
      target: { value: "secret-pass" },
    });
    const submitBtn = screen
      .getAllByRole("button", { name: /^Unlock$/ })
      .find((btn) => btn.getAttribute("type") === "submit")!;
    fireEvent.click(submitBtn);

    await waitFor(() => {
      const busyBtn = screen.getByRole("button", { name: "Unlocking…" }) as HTMLButtonElement;
      expect(busyBtn.disabled).toBe(true);
    });
    expect(onUnlockVault).toHaveBeenCalledWith("vault-locked", "secret-pass", true);

    await act(async () => {
      resolveUnlock();
    });

    await waitFor(() => {
      expect(screen.queryByPlaceholderText("Enter database password")).toBeNull();
    });
  });
});
