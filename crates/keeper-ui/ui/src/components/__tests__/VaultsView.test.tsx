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
  database_path: "C:\\Users\\alice\\Work.kdbx",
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
    username: "ops@example.com",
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
  custom_attribute_keys: ["environment"],
  attachments: [],
  actions: [],
};

describe("VaultsView 3-pane workspace & zero-plaintext invariant", () => {
  it("renders inline Entry Details with zero-plaintext password row (no reveal button) and collapsed Technical details", async () => {
    const onCopyPassword = vi.fn().mockResolvedValue({
      vault_id: "vault-1",
      entry_id: "ent-1",
      kind: "password",
      ttl_seconds: 30,
      message: "Password copied (clears in 30s).",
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
        onCopyPassword={onCopyPassword}
        onCopyTotp={vi.fn().mockResolvedValue({
          vault_id: "vault-1",
          entry_id: "ent-1",
          kind: "totp",
          ttl_seconds: 30,
          message: "Copied",
        })}
      />,
    );

    // Inline right detail pane auto-loads first entry without needing a modal drawer
    const detailHeading = await screen.findByRole("heading", { name: "API Key" });
    expect(detailHeading).toBeTruthy();

    // Password is strictly masked with NO reveal/eye button on the entry detail row
    expect(screen.getByTestId("masked-password-value").textContent).toBe("••••••••••••");
    expect(screen.queryByRole("button", { name: /Reveal password/i })).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Copy Password" }));
    await waitFor(() => expect(onCopyPassword).toHaveBeenCalledWith("vault-1", "ent-1"));
    expect(screen.getByText("Password copied (clears in 30s).")).toBeTruthy();

    // Technical details starts collapsed and holds kp:// URI + Entry ID
    const summary = screen.getByText("Technical details");
    const detailsEl = summary.closest("details") as HTMLDetailsElement;
    expect(detailsEl.open).toBe(false);
    expect(detailsEl.textContent).toContain("kp://work-vault/Production/API%20Key");
    expect(detailsEl.textContent).toContain("ent-1");
  });

  it("creates, edits, and deletes entries and creates folders", async () => {
    const onCreateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      id: "ent-2",
      title: "New Service",
      username: "svc-user",
    });
    const onUpdateEntry = vi.fn().mockResolvedValue({
      ...sampleDetail,
      id: "ent-2",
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

    await screen.findByRole("heading", { name: "API Key" });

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
    fireEvent.click(screen.getByRole("button", { name: /Add Account/i }));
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

    // 3. Edit Entry from inline detail pane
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
    await waitFor(() => expect(onDeleteEntry).toHaveBeenCalledWith("vault-1", "ent-2"));
  });

  it("refreshes inline Entry Details live and clears it if the entry was recycled", async () => {
    const updatedDetail: EntryDetail = {
      ...sampleDetail,
      title: "Cloud Studio Key",
      group_id: "grp-studio",
      group_path: ["Cloud Studio"],
    };
    const onLoadDetail = vi
      .fn()
      .mockResolvedValueOnce(sampleDetail)
      .mockResolvedValueOnce(updatedDetail);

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

    await screen.findByRole("heading", { name: "API Key" });
    expect(onLoadDetail).toHaveBeenCalledTimes(1);

    rerender(
      <VaultsView
        {...baseProps}
        entries={[
          {
            ...sampleEntries[0],
            title: "Cloud Studio Key",
            group_id: "grp-studio",
            group_path: ["Cloud Studio"],
          },
        ]}
        refreshVersion={2}
      />,
    );

    await waitFor(() => expect(onLoadDetail).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Cloud Studio Key" })).toBeTruthy(),
    );
    expect(screen.getByText(/Work Vault \/ Cloud Studio/)).toBeTruthy();

    rerender(<VaultsView {...baseProps} entries={[]} refreshVersion={3} />);

    await waitFor(() =>
      expect(screen.getByRole("heading", { name: "Select an account" })).toBeTruthy(),
    );
  });

  it("displays copy password and copy TOTP errors cleanly in inline detail feedback", async () => {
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

    await screen.findByRole("heading", { name: "API Key" });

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

    fireEvent.click(screen.getByRole("button", { name: /Add Account/i }));
    fireEvent.change(screen.getByPlaceholderText("e.g. GitHub Release Token"), {
      target: { value: "Policy Entry" },
    });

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

  it("renders Autonomous Sandbox banner with quick Disable and calm Lock Card with SMB retry status", async () => {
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

    expect(screen.getByText("Autonomous Sandbox Vault")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Disable" }));
    await waitFor(() => expect(onSetAutonomous).toHaveBeenCalledWith("vault-auto", false, null));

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

    expect(screen.getByText(/Waiting for vault file \(SMB retry active\)\.\.\./i)).toBeTruthy();
    expect(screen.getByRole("heading", { name: "Unlock NAS Vault" })).toBeTruthy();
  });

  it("AutonomousModeModal forwards trusted pointer and settled keyboard interaction provenance", async () => {
    vi.useFakeTimers();
    try {
      const onConfirm = vi.fn().mockResolvedValue(undefined);
      render(
        <AutonomousModeModal vault={sampleVault} onCancel={vi.fn()} onConfirm={onConfirm} />,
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
    } finally {
      vi.useRealTimers();
    }
  });

  it("Calm inline lock card shows busy state while unlocking with password and eye toggle", async () => {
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

    expect(screen.getByRole("heading", { name: "Unlock Locked Vault" })).toBeTruthy();

    const pwInput = screen.getByPlaceholderText("Enter database password") as HTMLInputElement;
    expect(pwInput.type).toBe("password");
    fireEvent.click(screen.getByRole("button", { name: "Show password" }));
    expect(pwInput.type).toBe("text");
    fireEvent.change(pwInput, { target: { value: "secret-pass" } });

    fireEvent.click(screen.getByRole("button", { name: "Unlock Locked Vault" }));

    await waitFor(() => {
      const busyBtn = screen.getByRole("button", { name: "Unlocking…" }) as HTMLButtonElement;
      expect(busyBtn.disabled).toBe(true);
    });
    expect(onUnlockVault).toHaveBeenCalledWith("vault-locked", "secret-pass", true);

    await act(async () => {
      resolveUnlock();
    });

    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Unlock Locked Vault" })).toBeTruthy();
    });
  });
});
